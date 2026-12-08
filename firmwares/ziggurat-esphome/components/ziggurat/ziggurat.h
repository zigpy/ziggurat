#pragma once

#include <cstddef>
#include <cstdint>

#include <driver/gpio.h>
#include <driver/uart.h>

#include "esphome/components/uart/uart_component.h"
#include "esphome/core/component.h"

namespace esphome::ziggurat {

// The RCP's UART, with hardware flow control, and its control lines
struct RcpConfig
{
    uart_port_t uart_port;
    int         baud_rate;
    gpio_num_t  tx_pin;
    gpio_num_t  rx_pin;
    gpio_num_t  rts_pin;
    gpio_num_t  cts_pin;
    gpio_num_t  bootloader_pin = GPIO_NUM_NC;
};

// Holds the RCP out of its bootloader, opens its UART, and starts Ziggurat. Is also a
// virtual UART that carries the binary control protocol: bytes written go to Ziggurat and
// bytes read come from it, so a serial_proxy can forward it to a client
class Ziggurat : public uart::UARTComponent, public Component
{
public:
    void setup() override;
    void dump_config() override;

    void set_uart_port(uint8_t port)
    {
        this->rcp_.uart_port = static_cast<uart_port_t>(port);
    }
    void set_baud_rate(uint32_t baud_rate)
    {
        this->rcp_.baud_rate = baud_rate;
    }
    void set_tx_pin(uint8_t pin)
    {
        this->rcp_.tx_pin = static_cast<gpio_num_t>(pin);
    }
    void set_rx_pin(uint8_t pin)
    {
        this->rcp_.rx_pin = static_cast<gpio_num_t>(pin);
    }
    void set_rts_pin(uint8_t pin)
    {
        this->rcp_.rts_pin = static_cast<gpio_num_t>(pin);
    }
    void set_cts_pin(uint8_t pin)
    {
        this->rcp_.cts_pin = static_cast<gpio_num_t>(pin);
    }
    void set_bootloader_pin(uint8_t pin)
    {
        this->rcp_.bootloader_pin = static_cast<gpio_num_t>(pin);
    }

    void                  write_array(const uint8_t *data, size_t len) override;
    bool                  peek_byte(uint8_t *data) override;
    bool                  read_array(uint8_t *data, size_t len) override;
    size_t                available() override;
    size_t                available_for_write() override;
    uart::UARTFlushResult flush() override;
    // Line settings mean nothing to a virtual UART
    void load_settings(bool dump_config) override
    {
    }

protected:
    void check_logger_conflict() override
    {
    }

    RcpConfig rcp_;
};

// The FreeRTOS task Ziggurat runs on, and the C platform layer, in ziggurat_glue.cpp
void glue_init_board(const RcpConfig &rcp);
void glue_start();

} // namespace esphome::ziggurat
