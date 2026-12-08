// The ESP-IDF platform layer under libziggurat_esp_idf.a (ziggurat_esp_idf.h).
//
// All Rust code runs on one FreeRTOS task. Other tasks only set notification bits on it:
// the esp_timer task when the timer fires, a UART event task when the RCP sends bytes, and
// ESPHome's main loop when a client writes to or reads from the virtual UART. The Ziggurat
// task hands each bit to Rust and polls the executor.

#include "ziggurat.h"

#include <cstring>

#include <aes/esp_aes.h>
#include <driver/gpio.h>
#include <driver/uart.h>
#include <esp_random.h>
#include <esp_system.h>
#include <esp_timer.h>
#include <freertos/FreeRTOS.h>
#include <freertos/queue.h>
#include <freertos/stream_buffer.h>
#include <freertos/task.h>
#include <nvs.h>

#include "ziggurat_esp_idf.h"
#include "esphome/core/application.h"
#include "esphome/core/log.h"

namespace esphome::ziggurat {

static const char *const TAG = "ziggurat";

// ZBT-2: the S3 side of the EFR32MG24's EUSART0, which runs OpenThread RCP at 460800 baud
// with hardware flow control. The S3's RTS drives the MG24's CTS and the reverse
static constexpr uart_port_t RCP_UART       = UART_NUM_1;
static constexpr int         RCP_BAUD_RATE  = 460800;
static constexpr gpio_num_t  PIN_TX         = GPIO_NUM_14; // MG24 PA08 RX
static constexpr gpio_num_t  PIN_RX         = GPIO_NUM_13; // MG24 PA07 TX
static constexpr gpio_num_t  PIN_RTS        = GPIO_NUM_11; // MG24 PA05 CTS
static constexpr gpio_num_t  PIN_CTS        = GPIO_NUM_12; // MG24 PA00 RTS
static constexpr gpio_num_t  PIN_MG24_RESET = GPIO_NUM_4;
static constexpr gpio_num_t  PIN_MG24_BOOT  = GPIO_NUM_10; // MG24 PA06, low enters the bootloader

static constexpr int UART_RX_BUFFER   = 4096;
static constexpr int UART_TX_BUFFER   = 2048;
static constexpr int UART_EVENT_QUEUE = 32;

// The virtual UART's buffers, each with one writer and one reader task
static constexpr size_t HOST_BUFFER = 4096;

// Ziggurat's state, next to ESPHome's own "esphome" namespace. ESPHome initializes NVS
// before any component sets up
static constexpr const char *NVS_NAMESPACE = "ziggurat";

static constexpr uint32_t BIT_TIMER   = 1 << 0;
static constexpr uint32_t BIT_UART    = 1 << 1;
static constexpr uint32_t BIT_HOST_RX = 1 << 2;
static constexpr uint32_t BIT_HOST_TX = 1 << 3;

static TaskHandle_t         s_task;
static StreamBufferHandle_t s_to_ziggurat;
static StreamBufferHandle_t s_to_client;
static esp_timer_handle_t   s_timer;
static QueueHandle_t        s_uart_events;
static portMUX_TYPE         s_mux = portMUX_INITIALIZER_UNLOCKED;
static nvs_handle_t         s_nvs;

static void notify(uint32_t bit)
{
    xTaskNotify(s_task, bit, eSetBits);
}

static void timer_callback(void *)
{
    notify(BIT_TIMER);
}

static void uart_event_task(void *)
{
    uart_event_t event;
    for (;;)
    {
        xQueueReceive(s_uart_events, &event, portMAX_DELAY);
        switch (event.type)
        {
        case UART_DATA:
            notify(BIT_UART);
            break;
        // The driver stops draining the FIFO until it is read, and flow control holds the RCP
        case UART_BUFFER_FULL:
            ESP_LOGW(TAG, "RCP UART buffer full");
            notify(BIT_UART);
            break;
        // With flow control, the FIFO cannot overflow
        case UART_FIFO_OVF:
            ESP_LOGE(TAG, "RCP UART FIFO overflow");
            abort();
        default:
            ESP_LOGW(TAG, "RCP UART event %d", event.type);
            break;
        }
    }
}

static void ziggurat_task(void *)
{
    s_task = xTaskGetCurrentTaskHandle();

    esp_timer_create_args_t timer_args = {};
    timer_args.callback                = timer_callback;
    timer_args.dispatch_method         = ESP_TIMER_TASK;
    timer_args.name                    = "ziggurat";
    ESP_ERROR_CHECK(esp_timer_create(&timer_args, &s_timer));
    xTaskCreate(uart_event_task, "zig_uart", 3072, nullptr, 6, nullptr);
    ESP_ERROR_CHECK(nvs_open(NVS_NAMESPACE, NVS_READWRITE, &s_nvs));

    ziggurat_start();
    for (;;)
    {
        ziggurat_process();
        uint32_t bits;
        xTaskNotifyWait(0, UINT32_MAX, &bits, portMAX_DELAY);
        if (bits & BIT_TIMER)
        {
            ziggurat_timer_fired();
        }
        if (bits & BIT_UART)
        {
            ziggurat_uart_ready();
        }
        if (bits & BIT_HOST_RX)
        {
            ziggurat_host_ready();
        }
        if (bits & BIT_HOST_TX)
        {
            ziggurat_host_send_ready();
        }
    }
}

void glue_init_board()
{
    // Both lines high before they become outputs, or the MG24 resets. RESET is open drain
    // and left released, so a debugger can still drive it
    gpio_set_level(PIN_MG24_RESET, 1);
    gpio_set_level(PIN_MG24_BOOT, 1);

    gpio_config_t boot = {};
    boot.pin_bit_mask  = 1ULL << PIN_MG24_BOOT;
    boot.mode          = GPIO_MODE_OUTPUT;
    boot.pull_up_en    = GPIO_PULLUP_ENABLE;
    ESP_ERROR_CHECK(gpio_config(&boot));

    gpio_config_t reset = {};
    reset.pin_bit_mask  = 1ULL << PIN_MG24_RESET;
    reset.mode          = GPIO_MODE_OUTPUT_OD;
    ESP_ERROR_CHECK(gpio_config(&reset));

    uart_config_t uart       = {};
    uart.baud_rate           = RCP_BAUD_RATE;
    uart.data_bits           = UART_DATA_8_BITS;
    uart.parity              = UART_PARITY_DISABLE;
    uart.stop_bits           = UART_STOP_BITS_1;
    uart.flow_ctrl           = UART_HW_FLOWCTRL_CTS_RTS;
    uart.rx_flow_ctrl_thresh = 100;
    uart.source_clk          = UART_SCLK_DEFAULT;
    ESP_ERROR_CHECK(uart_driver_install(RCP_UART, UART_RX_BUFFER, UART_TX_BUFFER, UART_EVENT_QUEUE, &s_uart_events, 0));
    ESP_ERROR_CHECK(uart_param_config(RCP_UART, &uart));
    ESP_ERROR_CHECK(uart_set_pin(RCP_UART, PIN_TX, PIN_RX, PIN_RTS, PIN_CTS));
}

void glue_start()
{
    s_to_ziggurat = xStreamBufferCreate(HOST_BUFFER, 1);
    s_to_client   = xStreamBufferCreate(HOST_BUFFER, 1);
    xTaskCreate(ziggurat_task, "ziggurat", 16384, nullptr, 5, nullptr);
}

// The virtual UART, called from ESPHome's main loop

void Ziggurat::write_array(const uint8_t *data, size_t len)
{
    // The serial proxy trims writes to available_for_write()
    size_t sent = xStreamBufferSend(s_to_ziggurat, data, len, 0);
    assert(sent == len);
    notify(BIT_HOST_RX);
}

// A stream buffer cannot peek, and the serial proxy never does
bool Ziggurat::peek_byte(uint8_t *data)
{
    abort();
}

bool Ziggurat::read_array(uint8_t *data, size_t len)
{
    size_t read = xStreamBufferReceive(s_to_client, data, len, 0);
    notify(BIT_HOST_TX);
    return read == len;
}

size_t Ziggurat::available()
{
    return xStreamBufferBytesAvailable(s_to_client);
}

size_t Ziggurat::available_for_write()
{
    return xStreamBufferSpacesAvailable(s_to_ziggurat);
}

uart::UARTFlushResult Ziggurat::flush()
{
    return uart::UARTFlushResult::UART_FLUSH_RESULT_ASSUMED_SUCCESS;
}

} // namespace esphome::ziggurat

using namespace esphome::ziggurat;

extern "C" {

uint64_t ziggurat_platform_time_now_us(void)
{
    return esp_timer_get_time();
}

void ziggurat_platform_timer_arm(uint64_t deadline_us)
{
    // Fails harmlessly when the timer is not running
    esp_timer_stop(s_timer);
    if (deadline_us == UINT64_MAX)
    {
        return;
    }
    uint64_t now = esp_timer_get_time();
    ESP_ERROR_CHECK(esp_timer_start_once(s_timer, deadline_us > now ? deadline_us - now : 0));
}

bool ziggurat_platform_on_task(void)
{
    return xTaskGetCurrentTaskHandle() == s_task;
}

void ziggurat_platform_critical_enter(void)
{
    taskENTER_CRITICAL(&s_mux);
}

void ziggurat_platform_critical_exit(void)
{
    taskEXIT_CRITICAL(&s_mux);
}

void ziggurat_platform_entropy(uint8_t *buf, size_t len)
{
    esp_fill_random(buf, len);
}

void ziggurat_platform_aes128_ecb(const uint8_t *key, uint8_t *block)
{
    esp_aes_context aes;
    esp_aes_init(&aes);
    ESP_ERROR_CHECK(esp_aes_setkey(&aes, key, 128));
    ESP_ERROR_CHECK(esp_aes_crypt_ecb(&aes, ESP_AES_ENCRYPT, block, block));
    esp_aes_free(&aes);
}

void ziggurat_platform_aes128_cbc(const uint8_t *key, const uint8_t *input, uint8_t *output, size_t len)
{
    uint8_t         iv[16] = {};
    esp_aes_context aes;
    esp_aes_init(&aes);
    ESP_ERROR_CHECK(esp_aes_setkey(&aes, key, 128));
    ESP_ERROR_CHECK(esp_aes_crypt_cbc(&aes, ESP_AES_ENCRYPT, len, iv, input, output));
    esp_aes_free(&aes);
}

void ziggurat_platform_aes128_ctr(const uint8_t *key,
                                  const uint8_t *counter,
                                  const uint8_t *input,
                                  uint8_t       *output,
                                  size_t         len)
{
    uint8_t nonce_counter[16];
    uint8_t stream_block[16];
    size_t  offset = 0;
    memcpy(nonce_counter, counter, sizeof(nonce_counter));
    esp_aes_context aes;
    esp_aes_init(&aes);
    ESP_ERROR_CHECK(esp_aes_setkey(&aes, key, 128));
    ESP_ERROR_CHECK(esp_aes_crypt_ctr(&aes, len, &offset, nonce_counter, stream_block, input, output));
    esp_aes_free(&aes);
}

size_t ziggurat_platform_uart_read(uint8_t *buf, size_t cap)
{
    int read = uart_read_bytes(RCP_UART, buf, cap, 0);
    assert(read >= 0);
    return read;
}

void ziggurat_platform_uart_write(const uint8_t *data, size_t len)
{
    int written = uart_write_bytes(RCP_UART, data, len);
    assert(written == static_cast<int>(len));
}

size_t ziggurat_platform_host_read(uint8_t *buf, size_t cap)
{
    return xStreamBufferReceive(s_to_ziggurat, buf, cap, 0);
}

bool ziggurat_platform_host_write(const uint8_t *data, size_t len)
{
    // The only writer, so the space can only grow before the send
    if (xStreamBufferSpacesAvailable(s_to_client) < len)
    {
        return false;
    }
    size_t sent = xStreamBufferSend(s_to_client, data, len, 0);
    assert(sent == len);
    esphome::App.wake_loop_threadsafe();
    return true;
}

void ziggurat_platform_hard_reset(void)
{
    esp_restart();
}

size_t ziggurat_platform_store_read(const char *key, uint8_t *buf, size_t cap)
{
    size_t    len = cap;
    esp_err_t err = nvs_get_blob(s_nvs, key, buf, &len);
    if (err == ESP_ERR_NVS_NOT_FOUND)
    {
        return 0;
    }
    ESP_ERROR_CHECK(err);
    return len;
}

void ziggurat_platform_store_write(const char *key, const uint8_t *data, size_t len)
{
    ESP_ERROR_CHECK(nvs_set_blob(s_nvs, key, data, len));
    ESP_ERROR_CHECK(nvs_commit(s_nvs));
}

void ziggurat_platform_store_erase(void)
{
    ESP_ERROR_CHECK(nvs_erase_all(s_nvs));
    ESP_ERROR_CHECK(nvs_commit(s_nvs));
}

void ziggurat_platform_store_erase_key(const char *key)
{
    esp_err_t err = nvs_erase_key(s_nvs, key);
    if (err == ESP_ERR_NVS_NOT_FOUND)
    {
        return;
    }
    ESP_ERROR_CHECK(err);
    ESP_ERROR_CHECK(nvs_commit(s_nvs));
}

void ziggurat_platform_store_keys(void (*found)(void *context, const char *key), void *context)
{
    nvs_iterator_t it  = nullptr;
    esp_err_t      err = nvs_entry_find_in_handle(s_nvs, NVS_TYPE_BLOB, &it);
    while (err == ESP_OK)
    {
        nvs_entry_info_t info;
        ESP_ERROR_CHECK(nvs_entry_info(it, &info));
        found(context, info.key);
        err = nvs_entry_next(&it);
    }
    nvs_release_iterator(it);
    if (err != ESP_ERR_NVS_NOT_FOUND)
    {
        ESP_ERROR_CHECK(err);
    }
}

void ziggurat_platform_log(uint8_t level, const uint8_t *msg, size_t len)
{
    switch (level)
    {
    case 1:
        ESP_LOGE(TAG, "%.*s", static_cast<int>(len), msg);
        break;
    case 2:
        ESP_LOGW(TAG, "%.*s", static_cast<int>(len), msg);
        break;
    case 3:
        ESP_LOGI(TAG, "%.*s", static_cast<int>(len), msg);
        break;
    default:
        ESP_LOGD(TAG, "%.*s", static_cast<int>(len), msg);
        break;
    }
}

void ziggurat_platform_panic(const uint8_t *msg, size_t len)
{
    static char message[257];
    len = len < sizeof(message) - 1 ? len : sizeof(message) - 1;
    memcpy(message, msg, len);
    message[len] = '\0';
    esp_system_abort(message);
}

} // extern "C"
