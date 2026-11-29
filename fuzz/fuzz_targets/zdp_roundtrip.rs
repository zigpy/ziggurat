#![no_main]

use core::fmt::Debug;
use libfuzzer_sys::fuzz_target;
use ziggurat_zigbee::aps::asdu::AsduWriter;
use ziggurat_zigbee::aps::frame::Asdu;
use ziggurat_zigbee::zdp::{
    DeviceAnnce, MgmtLqiReq, MgmtLqiRsp, MgmtRtgReq, MgmtRtgRsp, ParentAnnce, ParentAnnceRsp,
    ZdpCommand,
};

fn roundtrip<T: ZdpCommand + Clone + PartialEq + Debug>(data: &[u8]) {
    let mut bytes = Asdu::new();
    let capacity = bytes.capacity();

    // A command parsed from no more bytes than an ASDU holds serializes to no more
    // either, so serialization never cuts its page short
    if data.len() > capacity {
        return;
    }

    if let Ok((tsn, command)) = T::deserialize(data)
        && command
            .clone()
            .serialize(tsn, &mut AsduWriter::new(&mut bytes, capacity, capacity))
            .is_ok()
    {
        let (tsn2, reparsed) = T::deserialize(&bytes).expect("re-parsing our own serialization");
        assert_eq!((tsn, command), (tsn2, reparsed), "round-trip changed the command");
    }
}

fuzz_target!(|data: &[u8]| {
    roundtrip::<DeviceAnnce>(data);
    roundtrip::<ParentAnnce>(data);
    roundtrip::<ParentAnnceRsp>(data);
    roundtrip::<MgmtLqiReq>(data);
    roundtrip::<MgmtLqiRsp>(data);
    roundtrip::<MgmtRtgReq>(data);
    roundtrip::<MgmtRtgRsp>(data);
});
