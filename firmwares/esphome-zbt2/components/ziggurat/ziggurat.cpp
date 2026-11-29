#include "ziggurat.h"

#include "esphome/core/log.h"

namespace esphome::ziggurat {

static const char *const TAG = "ziggurat";

void Ziggurat::setup()
{
    glue_init_board();
    glue_start();
}

void Ziggurat::dump_config()
{
    ESP_LOGCONFIG(TAG, "Ziggurat router over Spinel, control protocol on a virtual UART");
}

} // namespace esphome::ziggurat
