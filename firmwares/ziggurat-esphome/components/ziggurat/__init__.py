"""Runs the Ziggurat Zigbee stack as a router on an ESP32-S3, driving an RCP over Spinel.

The component is also a UART that carries the binary control protocol, for a serial_proxy to forward.
"""

from pathlib import Path
import shutil

from esphome import pins
import esphome.codegen as cg
from esphome.components import esp32, uart
from esphome.components.const import CONF_RTS_PIN
import esphome.config_validation as cv
from esphome.const import CONF_BAUD_RATE, CONF_ID, CONF_RX_PIN, CONF_TX_PIN
from esphome.types import ConfigType

# components/ziggurat/__init__.py -> the ziggurat repository root
CRATE = Path(__file__).resolve().parents[4] / "crates" / "ziggurat-esp-idf"
STATICLIB = CRATE / "target" / "xtensa-esp32s3-none-elf" / "release" / "libziggurat_esp_idf.a"

# Cargo runs on every build and does nothing when the crate is unchanged. The crate's
# rust-toolchain.toml selects the `esp` toolchain.
CARGO_CMAKE = """
add_custom_target(ziggurat_cargo
    COMMAND "{cargo}" build --release
    WORKING_DIRECTORY "{crate}"
    BYPRODUCTS "{staticlib}"
    USES_TERMINAL
)
add_dependencies(${{COMPONENT_LIB}} ziggurat_cargo)
target_include_directories(${{COMPONENT_LIB}} PRIVATE "{crate}/include")
target_link_libraries(${{COMPONENT_LIB}} PUBLIC "{staticlib}")
"""

AUTO_LOAD = ["uart"]

CONF_UART_PORT = "uart_port"
CONF_CTS_PIN = "cts_pin"
CONF_BOOTLOADER_PIN = "bootloader_pin"

ziggurat_ns = cg.esphome_ns.namespace("ziggurat")
Ziggurat = ziggurat_ns.class_("Ziggurat", cg.Component, uart.UARTComponent)

CONFIG_SCHEMA = cv.All(
    cv.Schema(
        {
            cv.GenerateID(): cv.declare_id(Ziggurat),
            # The ESP32-S3 has UART0 to UART2
            cv.Required(CONF_UART_PORT): cv.int_range(min=0, max=2),
            cv.Required(CONF_BAUD_RATE): cv.int_range(min=1),
            cv.Required(CONF_TX_PIN): pins.internal_gpio_output_pin_number,
            cv.Required(CONF_RX_PIN): pins.internal_gpio_input_pin_number,
            cv.Required(CONF_RTS_PIN): pins.internal_gpio_output_pin_number,
            cv.Required(CONF_CTS_PIN): pins.internal_gpio_input_pin_number,
            cv.Optional(CONF_BOOTLOADER_PIN): pins.internal_gpio_output_pin_number,
        }
    ).extend(cv.COMPONENT_SCHEMA),
    esp32.only_on_variant(supported=[esp32.VARIANT_ESP32S3]),
)


async def to_code(config: ConfigType) -> None:
    var = cg.new_Pvariable(config[CONF_ID])
    await cg.register_component(var, config)

    cg.add(var.set_uart_port(config[CONF_UART_PORT]))
    cg.add(var.set_baud_rate(config[CONF_BAUD_RATE]))
    cg.add(var.set_tx_pin(config[CONF_TX_PIN]))
    cg.add(var.set_rx_pin(config[CONF_RX_PIN]))
    cg.add(var.set_rts_pin(config[CONF_RTS_PIN]))
    cg.add(var.set_cts_pin(config[CONF_CTS_PIN]))
    if CONF_BOOTLOADER_PIN in config:
        cg.add(var.set_bootloader_pin(config[CONF_BOOTLOADER_PIN]))

    esp32.add_src_cmake(
        CARGO_CMAKE.format(
            cargo=shutil.which("cargo"), crate=CRATE.as_posix(), staticlib=STATICLIB.as_posix()
        )
    )
