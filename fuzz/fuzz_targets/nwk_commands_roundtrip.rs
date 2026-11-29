#![no_main]

use libfuzzer_sys::fuzz_target;
use ziggurat_zigbee::nwk::commands::NwkCommand;
use ziggurat_zigbee::nwk::frame::Nsdu;

fuzz_target!(|data: &[u8]| {
    // A NWK command arrives as the payload of a NWK frame, so it fits in an NSDU
    if data.len() > Nsdu::new().capacity() {
        return;
    }

    let command = NwkCommand::from_bytes(data);
    let reparsed = NwkCommand::from_bytes(&command.to_bytes());
    assert_eq!(command, reparsed, "round-trip changed the command");
});
