#![no_main]

use libfuzzer_sys::fuzz_target;
use payswitch::adapters::iso8583::Iso8583Message;

fuzz_target!(|data: &[u8]| {
    if let Ok(msg) = Iso8583Message::unpack(data) {
        let repacked = msg.pack();
        let _ = Iso8583Message::unpack(&repacked);
    }
});
