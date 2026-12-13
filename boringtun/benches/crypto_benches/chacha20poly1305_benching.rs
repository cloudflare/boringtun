use aead::inout::InOutBuf;
use aead::{AeadInOut, KeyInit};
use criterion::{BenchmarkId, Criterion, Throughput};
use rand::{rngs::SysRng, TryRng};

fn chacha20poly1305_encrypt(key_bytes: &[u8], buf: &mut [u8]) {
    let len = buf.len();
    let n = len - 16;

    let aead = chacha20poly1305::ChaCha20Poly1305::new_from_slice(key_bytes).unwrap();
    let nonce = chacha20poly1305::Nonce::default();

    let tag = aead
        .encrypt_inout_detached(&nonce, &[], InOutBuf::from(&mut buf[..n]))
        .unwrap();

    buf[n..].copy_from_slice(tag.as_ref());
}

pub fn bench_chacha20poly1305(c: &mut Criterion) {
    let mut group = c.benchmark_group("chacha20poly1305");

    group.sample_size(1000);

    for size in [128, 192, 1400, 8192] {
        group.throughput(Throughput::Bytes(size as u64));

        group.bench_with_input(
            BenchmarkId::new("chacha20poly1305", size),
            &size,
            |b, i| {
                let mut key = [0; 32];
                let mut buf = vec![0; i + 16];

                let mut rng = SysRng::default();

                rng.try_fill_bytes(&mut key).unwrap();
                rng.try_fill_bytes(&mut buf).unwrap();

                b.iter(|| chacha20poly1305_encrypt(&key, &mut buf));
            },
        );
    }

    group.finish();
}
