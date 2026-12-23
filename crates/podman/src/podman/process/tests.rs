use super::super::error::TAIL_CHUNK_BYTES;
use super::super::*;
use super::TailBuffer;

#[test]
fn tail_buffer_stays_bounded() {
    let mut tail = TailBuffer::new(2 * TAIL_CHUNK_BYTES);
    for i in 0..100_000u32 {
        tail.push(&[(b'a' + (i % 26) as u8)]);
    }
    assert_eq!(tail.len, 2 * TAIL_CHUNK_BYTES);
    assert!(tail.chunks.len() <= 4, "chunks: {}", tail.chunks.len());
    assert!(tail.truncated);
    let (text, truncated) = tail.into_string();
    assert!(truncated);
    assert_eq!(text.len(), 2 * TAIL_CHUNK_BYTES);
    // Window starts at i=83_616 ('a'), ends 99_999 ('d').
    assert!(text.starts_with('a'), "starts {:?}", &text[..8]);
    assert!(text.ends_with('d'), "ends {:?}", &text[text.len() - 8..]);

    let mut tail = TailBuffer::new(4);
    tail.push(b"0123456789");
    assert_eq!(tail.into_string(), ("6789".to_owned(), true));
    let mut tail = TailBuffer::new(16);
    tail.push(b"hello ");
    tail.push(b"world");
    assert_eq!(tail.into_string(), ("hello world".to_owned(), false));
}

#[test]
fn push_tail_huge_chunk_bounded() {
    let mut buf = String::new();
    push_tail(&mut buf, &"x".repeat(1_000_000), 100);
    assert_eq!(buf.len(), 100);
    assert!(buf.capacity() <= 8192, "capacity {}", buf.capacity());
    push_tail(&mut buf, &"é".repeat(1_000), 101);
    assert!(buf.len() <= 101);
    assert!(buf.chars().all(|c| c == 'é'));
    push_tail(&mut buf, "ignored", 0);
    assert!(buf.is_empty());
}
