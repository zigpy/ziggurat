#include "ziggurat.h"

#include "esphome/core/log.h"

namespace esphome::ziggurat {

static const char *const TAG = "ziggurat";

void Ziggurat::setup()
{
    glue_init_board(this->rcp_);
    glue_start();
}

void Ziggurat::dump_config()
{
    ESP_LOGCONFIG(TAG,
                  "Ziggurat router over Spinel, control protocol on a virtual UART\n"
                  "  RCP UART: UART%d at %d baud\n"
                  "  TX Pin: GPIO%d\n"
                  "  RX Pin: GPIO%d\n"
                  "  RTS Pin: GPIO%d\n"
                  "  CTS Pin: GPIO%d",
                  this->rcp_.uart_port, this->rcp_.baud_rate, this->rcp_.tx_pin, this->rcp_.rx_pin, this->rcp_.rts_pin,
                  this->rcp_.cts_pin);
    if (this->rcp_.bootloader_pin != GPIO_NUM_NC)
    {
        ESP_LOGCONFIG(TAG, "  Bootloader Pin: GPIO%d", this->rcp_.bootloader_pin);
    }
}

} // namespace esphome::ziggurat
