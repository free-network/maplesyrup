// Test vectors for maplesyrup's Rust port of Radica's log and room crypto, made with Radica's own JS.
// Usage: RADICA=<a Radica checkout with attester/node_modules> node tests/radica/vectors.mjs > tests/radica/vectors.json
const R = process.env.RADICA;
const ed = await import(`${R}/attester/node_modules/@noble/ed25519/index.js`);
const core = await import(`${R}/attester/src/core.js`);
const rc = await import(`${R}/attester/src/roomCrypto.js`);
const log = await import(`${R}/attester/src/freenetLog.js`);
const { bytesToHex } = await import(`${R}/shared/protocol.js`);

const seed = (b) => new Uint8Array(32).fill(b);
const a = seed(1), b = seed(2);
const pub = async (s) => bytesToHex(await ed.getPublicKeyAsync(s));
const [aPub, bPub] = [await pub(a), await pub(b)];
const app = "/v1/contract/web/Ex88TLL48HQPA6CuYQuhc2zKFjcEdUeHbreNBrfVL2Sw/";
const room = "privroom_1765000000000_0123456789abcdef0123456789abcdef";
const roomKey = seed(9);
const text = "héllo **Radica** @" + bPub;

console.log(JSON.stringify({
  app, room, a_pub: aPub, b_pub: bPub, room_key: bytesToHex(roomKey), text,
  log_message: core.logEntryMessage2(`room/${room}`, app, aPub, "abc123", 1765000000000, JSON.stringify({ type: "x" }), 7),
  entry: await core.signEntry(a, `room/${room}`, app, { type: "chat", n: 1 }, 1765000000000),
  shared_ab: bytesToHex(rc.x25519SharedSecret(a, bPub)),
  key_for_b: await rc.encryptRoomKeyForPeer(a, bPub, roomKey),
  sym: await rc.encryptWithSymmetricKey(roomKey, text),
  key_proof_b: rc.computeRoomJoinProof(roomKey, room, bPub),
  message: await log.signPrivateRoomMessage(a, room, text, roomKey),
}, null, 1));
