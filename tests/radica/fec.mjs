// FEC vectors from freenet-blob's own fec.js (scobru/freenet-blob 6164cc5), for src/radica/media.rs.
// Usage: node tests/radica/fec.mjs <freenet-blob checkout> > tests/radica/fec.json
const { encodeFEC } = await import(`${process.argv[2]}/src/fec.js`);
const { blake3 } = await import(`${process.env.RADICA}/attester/node_modules/@noble/hashes/blake3.js`);
const size = 5321;
const data = Uint8Array.from({ length: size }, (_, i) => (i * 7) % 251);
const r = encodeFEC(data, { shardSize: 1000 });
const hex = (b) => Buffer.from(b).toString("hex");
console.log(JSON.stringify({ size, k: r.k, m: r.m, shardSize: r.shardSize, shardHashes: r.shards.map((s) => hex(blake3(s.data))) }, null, 1));
