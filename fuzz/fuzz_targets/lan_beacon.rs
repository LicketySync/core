#![no_main]
//! A LAN beacon as the broadcast carrier's datagram and as the strings of a
//! TXT record, the input read as RDATA, each string after its length byte
//! (`protocol.md` 3.7, TM-3): what decodes is the one encoding of its beacon,
//! by either carrier.
use libfuzzer_sys::fuzz_target;
use licketysync_protocol::lan::Beacon;

fuzz_target!(|data: &[u8]| {
    if let Ok(beacon) = Beacon::decode(data) {
        assert_eq!(beacon.encode(), data);
        assert!(beacon.ports().quic() != 0 || beacon.ports().tcp() != 0);
        let strings = beacon.txt_strings();
        assert!(strings.len() <= 5);
        let strings: Vec<&[u8]> = strings.iter().map(Vec::as_slice).collect();
        assert_eq!(Beacon::from_txt_strings(&strings).as_ref(), Ok(&beacon));
    }
    let mut strings = Vec::new();
    let mut rest = data;
    while let Some((len, after)) = rest.split_first() {
        let (string, after) = after.split_at(after.len().min(usize::from(*len)));
        strings.push(string);
        rest = after;
    }
    if let Ok(beacon) = Beacon::from_txt_strings(&strings) {
        assert_eq!(beacon.txt_strings().len(), strings.len());
        assert_eq!(Beacon::decode(&beacon.encode()).as_ref(), Ok(&beacon));
    }
});
