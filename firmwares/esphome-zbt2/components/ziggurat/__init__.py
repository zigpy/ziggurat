"""Runs the Ziggurat Zigbee stack as a router on the ZBT-2's ESP32-S3, driving its EFR32MG24 RCP over Spinel.

The component is also a UART that carries the binary control protocol, for a serial_proxy to forward.
"""

from pathlib import Path
import shutil

import esphome.codegen as cg
from esphome.components import esp32, uart
import esphome.config_validation as cv
from esphome.const import CONF_ID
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

ziggurat_ns = cg.esphome_ns.namespace("ziggurat")
Ziggurat = ziggurat_ns.class_("Ziggurat", cg.Component, uart.UARTComponent)

CONFIG_SCHEMA = cv.All(
    cv.Schema({cv.GenerateID(): cv.declare_id(Ziggurat)}).extend(cv.COMPONENT_SCHEMA),
    esp32.only_on_variant(supported=[esp32.VARIANT_ESP32S3]),
)


async def to_code(config: ConfigType) -> None:
    var = cg.new_Pvariable(config[CONF_ID])
    await cg.register_component(var, config)

    esp32.add_src_cmake(
        CARGO_CMAKE.format(
            cargo=shutil.which("cargo"), crate=CRATE.as_posix(), staticlib=STATICLIB.as_posix()
        )
    )
