#![cfg(feature = "std")]

use rmp::decode::{LenError, MessageLen, MessageParseError};
use rmp::encode::*;
use rmp::Marker;

#[track_caller]
fn check_estimates(msg: &[u8], expected: &[i32]) {
    assert_eq!(msg.len() + 1, expected.len(), "off by {}", msg.len() as isize + 1 - expected.len() as isize);

    fn take_res(r: Result<usize, LenError>) -> (i32, usize) {
        match r {
            Err(r) => (r.len() as i32, r.len()),
            Ok(r) => (-(r as i32), r),
        }
    }

    let predicted = (0..=msg.len())
        .map(|partial_len| {
            let partial_msg = &msg[..partial_len];
            let (res, predicted) = take_res(MessageLen::len_of(partial_msg));
            assert!(predicted > partial_len.min(msg.len() - 1), "{predicted} > {partial_len}/{}", msg.len());
            res
        })
        .collect::<Vec<_>>();
    assert_eq!(expected, predicted, "quadratic");
    assert_eq!(msg.len(), MessageLen::len_of(msg).expect("complete message"));

    let mut incremental = MessageLen::with_limits(1024, 1<<16);
    let predicted = [&[][..]].into_iter().chain(msg.chunks(1)).map(|chunk| {
        let (res, _) = take_res(incremental.incremental_len(chunk));
        res
    }).collect::<Vec<_>>();
    assert_eq!(expected, predicted, "incremental");

    for frag_len in [1, 2, 3, 5, 7] {
        let mut incremental = MessageLen::with_limits(1024, msg.len());
        let predicted = [&[][..]].into_iter().chain(msg.chunks(frag_len)).map(|chunk| {
            match incremental.incremental_len(chunk) {
                Err(r) => r.len(),
                Ok(r) => r,
            }
        }).max().unwrap_or(usize::MAX);
        assert_eq!(msg.len(), predicted, "incremental {frag_len}");
    }
}

#[test]
fn large_length_estimates() {
    for (marker, len, required) in [
        (Marker::Bin32, u32::MAX - 1, 5 + u64::from(u32::MAX - 1)),
        (Marker::Ext32, u32::MAX - 1, 6 + u64::from(u32::MAX - 1)),
        (Marker::Array32, u32::MAX - 1, 5 + u64::from(u32::MAX - 1)),
        (Marker::Map32, u32::MAX / 2, 5 + u64::from(u32::MAX - 1)),
    ] {
        let mut parser = MessageLen::with_limits(1, usize::MAX);
        assert!(matches!(parser.incremental_len(&[marker.to_u8()]), Err(LenError::Truncated(_))));
        let result = parser.incremental_len(&len.to_be_bytes());
        match usize::try_from(required) {
            Ok(n) => assert!(matches!(result, Err(LenError::Truncated(end)) if end.get() == n)),
            Err(_) => assert!(matches!(result, Err(LenError::ParseError))),
        }
        parser.reset();
        assert_eq!(parser.end_in_fragment(&[marker.to_u8()]), Ok(None));
        let result = parser.end_in_fragment(&len.to_be_bytes());
        assert_eq!(result, usize::try_from(required).map(|_| None).map_err(|_| MessageParseError));
    }
}

#[test]
fn array() {
    assert_eq!(1, MessageLen::len_of(&[]).unwrap_err().len());

    let mut out = [0u8; 1];
    write_bool(&mut out.as_mut_slice(), true).unwrap();
    assert_eq!(1, MessageLen::len_of(&out).unwrap());

    let mut out = Vec::new();
    write_array_len(&mut out, 4).unwrap();
    write_u16(&mut out, 333).unwrap();
    write_bool(&mut out, true).unwrap();
    write_u64(&mut out, 1 << 33).unwrap();
    write_bin_len(&mut out, 5).unwrap();
    out.extend(b"hello");

    check_estimates(&out, &[1, 5, 5, 5, 7, 7, 14, 14, 14, 14, 14, 14, 14, 14, 15, 16, 21, 21, 21, 21, 21, -21]);
}

#[test]
fn map() {
    let mut out = Vec::new();
    write_map_len(&mut out, 3).unwrap();
        write_u16(&mut out, 333).unwrap();
        write_bool(&mut out, true).unwrap();

        write_str_len(&mut out, 5).unwrap();
        out.extend(b"hello");
        write_nil(&mut out).unwrap();

        write_f64(&mut out, 1.23).unwrap();
        write_map_len(&mut out, 2).unwrap();
            write_nil(&mut out).unwrap();
            out.push(Marker::Array32.to_u8());
                out.extend_from_slice(&1u32.to_be_bytes());
                write_uint8(&mut out, 3).unwrap();
            write_nil(&mut out).unwrap();
            write_u32(&mut out, 1).unwrap();


    check_estimates(&out, &[1, 7, 7, 7, 9, 9, 11, 11, 11, 11, 11, 14, 14, 21, 21, 21, 21, 21, 21, 21, 21, 22, 26, 26, 28, 28, 28, 28, 29, 31, 31, 35, 35, 35, 35, -35]);
}

#[test]
fn incremental_depth() {
    let msg = [0x92, 0x91, 0xc0, 0x90]; // [[nil], []]

    // Given `msg` is a valid message
    assert_eq!(msg.len(), MessageLen::with_limits(2, 16).incremental_len(&msg).unwrap());

    // Regression test: when reading the message in chunks, we used to fail due
    // to incorrect depth tracking
    let mut incremental = MessageLen::with_limits(2, 16);
    assert!(matches!(incremental.incremental_len(&msg[..2]), Err(LenError::Truncated(_))));
    assert_eq!(msg.len(), incremental.incremental_len(&msg[2..]).unwrap());
}

#[test]
fn nested() {
    let mut out = Vec::new();
    write_array_len(&mut out, 1).unwrap();
    write_array_len(&mut out, 1).unwrap();
    write_array_len(&mut out, 1).unwrap();
    out.push(Marker::Array32.to_u8());
    out.extend_from_slice(&1u32.to_be_bytes());
    write_array_len(&mut out, 1).unwrap();
    write_array_len(&mut out, 1).unwrap();
    write_array_len(&mut out, 1).unwrap();
    write_array_len(&mut out, 2).unwrap();
    write_array_len(&mut out, 1).unwrap();
    out.push(Marker::Array16.to_u8());
    out.extend_from_slice(&1u16.to_be_bytes());
    write_array_len(&mut out, 1).unwrap();
    write_array_len(&mut out, 1).unwrap();
    write_array_len(&mut out, 1).unwrap();
    write_array_len(&mut out, 1).unwrap();
    write_nil(&mut out).unwrap();
    write_nil(&mut out).unwrap();

    check_estimates(&out, &[1, 2, 3, 4, 8, 8, 8, 8, 9, 10, 11, 12, 14, 14, 16, 16, 17, 18, 19, 20, 21, 22, -22]);

    assert!(MessageLen::with_limits(4, 1 << 16).incremental_len(out.as_slice()).is_err());
    assert!(MessageLen::with_limits(14, 1 << 16).incremental_len(out.as_slice()).is_ok());
}

#[track_caller]
fn check_boundary(msg: &[u8], depth: usize) {
    let mut stream = msg.to_vec();
    stream.extend_from_slice(&[0xc0, 0xc1]);
    assert_eq!(MessageLen::len_of(&stream).unwrap(), msg.len());

    let mut parser = MessageLen::with_limits(depth, 1 << 20);
    for split in 0..=msg.len() {
        parser.reset();
        let result = parser.incremental_len(&stream[..split]);
        if split == msg.len() {
            assert_eq!(result.unwrap(), msg.len());
        } else {
            assert!(matches!(result, Err(LenError::Truncated(n)) if split < n.get() && n.get() <= msg.len()),
                "split {split}: {result:?}");
        }
        assert_eq!(parser.incremental_len(&stream[split..]).unwrap(), msg.len());

        parser.reset();
        let prefix = parser.end_in_fragment(&stream[..split]).unwrap();
        assert_eq!(prefix, (split == msg.len()).then_some(split));
        assert_eq!(parser.end_in_fragment(&stream[split..]), Ok(Some(msg.len() - split)));
        assert_eq!(parser.end_in_fragment(&[0xc1]), Ok(Some(0)));
    }
    parser.reset();
    for (i, byte) in msg.chunks(1).enumerate() {
        let result = parser.incremental_len(byte);
        if i + 1 == msg.len() {
            assert_eq!(result.unwrap(), msg.len());
        } else {
            assert!(matches!(result, Err(LenError::Truncated(n)) if i + 1 < n.get() && n.get() <= msg.len()));
        }
    }
    parser.reset();
    assert_eq!(parser.incremental_len(&stream[msg.len()..]).unwrap(), 1);
}

#[test]
fn end_in_fragment_shares_incremental_state() -> Result<(), Box<dyn std::error::Error>> {
    let mut parser = MessageLen::new();
    assert_eq!(parser.end_in_fragment(&[])?, None);
    assert_eq!(parser.incremental_len(&[0xc9]).unwrap_err().len(), 5);
    for byte in [0, 0, 0, 2, 0xff] {
        assert_eq!(parser.end_in_fragment(&[byte])?, None);
        assert_eq!(parser.end_in_fragment(&[])?, None);
    }
    assert_eq!(parser.incremental_len(&[0xc1]).unwrap_err().len(), 8);
    let last = [0xc1, 0xc0, 0xc1];
    let end = parser.end_in_fragment(&last)?.unwrap();
    assert_eq!(end, 1);
    assert_eq!(parser.incremental_len(&[]).unwrap(), 8);
    assert_eq!(parser.end_in_fragment(&[])?, Some(0));
    parser.reset();
    assert_eq!(parser.end_in_fragment(&last[end..])?, Some(1));
    Ok(())
}

#[test]
fn fixed_extensions() {
    for len in [1, 2, 4, 8, 16] {
        let mut msg = Vec::new();
        write_ext_meta(&mut msg, len, -1).unwrap();
        msg.extend(vec![0xc1; len as usize]);
        check_boundary(&msg, 0);
    }
}

#[test]
fn variable_extensions() {
    check_estimates(&[0xc7, 0, 0xc1], &[1, 2, 3, -3]);
    check_estimates(&[0xc8, 0, 2, 1, 2, 3], &[1, 3, 3, 6, 6, 6, -6]);
    check_estimates(&[0xc9, 0, 0, 0, 1, 0xff, 0], &[1, 5, 5, 5, 5, 7, 7, -7]);
    for len in [0, 3, 300, 65536] {
        let mut msg = Vec::new();
        write_ext_meta(&mut msg, len, 5).unwrap();
        msg.extend(vec![0xc1; len as usize]);
        check_boundary(&msg, 0);
    }
}

#[test]
fn nested_extensions() {
    check_boundary(&[
        0x92, 0x81, 0xd4, 0xc1, 0xc1, 0xc9, 0, 0, 0, 2, 0xff, 0x91, 0xc1,
        0x92, 0xc7, 0, 0, 0xc8, 0, 1, 1, 2,
    ], 2);
}

#[track_caller]
fn check_invalid(msg: &[u8], depth: usize, len: usize) {
    let mut parser = MessageLen::with_limits(depth, len);
    for split in 0..msg.len() {
        parser.reset();
        assert!(matches!(parser.incremental_len(&msg[..split]), Err(LenError::Truncated(_))));
        let first = parser.incremental_len(&msg[split..]);
        let next = parser.incremental_len(&[0xc0]);
        assert!(matches!(first, Err(LenError::ParseError)) && matches!(next, Err(LenError::ParseError)),
            "{msg:x?} split {split}: first {first:?}, next {next:?}");
        assert_eq!(parser.end_in_fragment(&[]), Err(MessageParseError));
        parser.reset();
        assert_eq!(parser.end_in_fragment(&msg[..split]), Ok(None));
        assert_eq!(parser.end_in_fragment(&msg[split..]), Err(MessageParseError));
        assert!(matches!(parser.incremental_len(&[0xc0]), Err(LenError::ParseError)));
        parser.reset();
        assert_eq!(parser.incremental_len(&[0xc0]).unwrap(), 1);
    }
}

#[test]
fn reserved_marker() {
    check_invalid(&[0xc1], 2, 16);
    check_invalid(&[0x91, 0x81, 0xc0, 0xc1], 2, 16);
}

#[test]
fn depth_limit() {
    check_invalid(&[0x91, 0x80], 1, 16);
    check_invalid(&[0x92, 0xcc, 1, 0x90], 1, 16);
    check_invalid(&[0x91, 0xdc], 1, 16);
}

#[test]
fn resume_innermost_sequence_first() {
    check_boundary(&[0x92, 0x92, 0xc0, 0xc0, 0x90], 2);
    check_invalid(&[0x92, 0x92, 0xc0, 0x90], 2, 16);
}

#[test]
fn length_limit() {
    check_invalid(&[0xda, 0, 4], 2, 4);
    check_invalid(&[0x92, 0xcc, 1, 0xc4, 5], 2, 4);
    check_invalid(&[0xdd, 0, 0, 0, 5], 2, 4);
    check_invalid(&[0xde, 0, 3], 2, 4);
    check_invalid(&[0xdf, 0x80, 0, 0, 0], 2, usize::MAX);
    check_invalid(&[0xc9, 0xff, 0xff, 0xff, 0xff], 2, usize::MAX);
    check_invalid(&[0xc8, 0, 4], 2, 4);
    assert_eq!(MessageLen::with_limits(0, 2).incremental_len(&[0xd4, 0, 0]).unwrap(), 3);
}

#[test]
fn fixed_length_limit() {
    for marker in [0xa5, 0x95, 0x83, 0xd7] {
        check_invalid(&[marker], 2, 4);
    }
}

#[test]
fn maximum_depth() {
    let limit = u16::MAX as usize;
    let mut parser = MessageLen::with_limits(limit, 2);
    for _ in 0..limit {
        assert!(matches!(parser.incremental_len(&[0x91]), Err(LenError::Truncated(_))));
    }
    assert!(matches!(parser.incremental_len(&[0x91]), Err(LenError::ParseError)));
    parser.reset();
    let mut msg = vec![0x91; limit];
    msg.push(0xc0);
    assert_eq!(parser.incremental_len(&msg).unwrap(), msg.len());
}

#[test]
fn every_marker() {
    for marker in 0..=255 {
        let mut msg = [0; 32];
        msg[0] = marker;
        match MessageLen::len_of(&msg) {
            Err(LenError::ParseError) => assert_eq!(marker, 0xc1),
            Ok(n) => assert!(marker != 0xc1 && (1..=msg.len()).contains(&n)),
            Err(err) => panic!("marker {marker:x}: {err:?}"),
        }
    }
}

quickcheck! {
    fn arbitrary_fragments(msg: Vec<u8>) -> bool {
        let mut parser = MessageLen::with_limits(8, 1024);
        let whole = parser.incremental_len(&msg);
        parser.reset();
        let mut split = parser.incremental_len(&[]);
        for byte in msg.chunks(1) {
            split = parser.incremental_len(byte);
        }
        match (whole, split) {
            (Ok(a), Ok(b)) => a == b && a <= msg.len(),
            (Err(LenError::ParseError), Err(LenError::ParseError)) => true,
            (Err(LenError::Truncated(a)), Err(LenError::Truncated(b))) => a == b && a.get() > msg.len(),
            _ => false,
        }
    }
}
