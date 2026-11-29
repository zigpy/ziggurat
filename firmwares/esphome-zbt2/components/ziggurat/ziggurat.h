#pragma once

#include <cstddef>
#include <cstdint>

#include "esphome/components/uart/uart_component.h"
#include "esphome/core/component.h"

namespace esphome::ziggurat {

// Holds the EFR32MG24 out of its bootloader, opens its UART, and starts Ziggurat. Is also a
// virtual UART that carries the binary control protocol: bytes written go to Ziggurat and
// bytes read come from it, so a serial_proxy can forward it to a client
class Ziggurat : public uart::UARTComponent, public Component
{
public:
    void setup() override;
    void dump_config() override;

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
};

// The FreeRTOS task Ziggurat runs on, and the C platform layer, in ziggurat_glue.cpp
void glue_init_board();
void glue_start();

} // namespace esphome::ziggurat
