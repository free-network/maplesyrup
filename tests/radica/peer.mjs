// A Radica peer for maplesyrup's e2e tests, built only from Radica's own code (scobru/radica attester/ and shared/),
// so the bridge is checked against Radica, not against itself.
// Usage: RADICA=<radica tree with attester/node_modules> NODE_WS=ws://… APP=<app path> node peer.mjs <command> < args.json
// Prints one JSON value. Seeds are 64 hex (an Ed25519 secret key).
const R = process.env.RADICA;
const ed = await import(`${R}/attester/node_modules/@noble/ed25519/index.js`);
const core = await import(`${R}/attester/src/core.js`);
const rc = await import(`${R}/attester/src/roomCrypto.js`);
const fl = await import(`${R}/attester/src/freenetLog.js`);
const { foldRoom } = await import(`${R}/shared/roomFold.js`);
const { bytesToHex, hexToBytes } = await import(`${R}/attester/src/core.js`);
const { encodeFEC, decodeFEC } = await import(`${R}/freenet-blob/src/fec.js`);
const { blake3 } = await import(`${R}/attester/node_modules/@noble/hashes/blake3.js`);
const stdlib = `${R}/attester/node_modules/@freenetorg/freenet-stdlib/dist/src`;
const fs = await import(`${stdlib}/index.js`);
const { ContractCodeT } = await import(`${stdlib}/common.js`);
const { RelatedContractsT } = await import(`${stdlib}/client-request.js`);

// Arguments as JSON on stdin (files are too big for a command line).
const [cmd] = process.argv.slice(2);
const a = JSON.parse((await (await import("node:fs/promises")).readFile("/dev/stdin", "utf8")) || "{}");
const app = process.env.APP;
const logs = await fl.openLogs({
  nodeWs: process.env.NODE_WS, app, log: () => {},
  logWasm: `${R}/ui/src/wasm/log.wasm`, feedWasm: `${R}/ui/src/wasm/contract.wasm`,
});
const api = await logs.connect();
const sk = a.seed ? hexToBytes(a.seed) : null;
const me = sk ? bytesToHex(await ed.getPublicKeyAsync(sk)) : null;
const append = async (log, body) => logs.append(api, log, await core.signEntry(sk, log, app, body));
const entries = async (log) => (await logs.getEntries(api, log)) ?? {};

// Chat media as ui/src/chatMedia.ts seals and publishes it (sealWithKey, sealChatMediaChunked, putMedia).
const MAX_PLAIN = 768 * 1024 - 28;
const mediaWasm = new Uint8Array(await (await import("node:fs/promises")).readFile(`${R}/ui/src/wasm/media.wasm`));
const mediaCodeHash = blake3(mediaWasm);
const mediaKey = (hash) => new fs.ContractKey(blake3(new Uint8Array([...mediaCodeHash, ...hexToBytes(hash)])), mediaCodeHash);
async function sealWithKey(plain, keyHex) {
  const k = await crypto.subtle.importKey("raw", hexToBytes(keyHex), { name: "AES-GCM" }, false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  return new Uint8Array([...iv, ...new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, k, plain))]);
}
async function openWithKey(sealed, hash, keyHex) {
  if (bytesToHex(blake3(sealed)) !== hash) return null;
  const k = await crypto.subtle.importKey("raw", hexToBytes(keyHex), { name: "AES-GCM" }, false, ["decrypt"]);
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: sealed.subarray(0, 12) }, k, sealed.subarray(12)));
}
async function putMedia(sealed) {
  const hash = bytesToHex(blake3(sealed));
  const contract = new fs.WasmContractV1(new ContractCodeT(Array.from(mediaWasm), Array.from(mediaCodeHash)), Array.from(hexToBytes(hash)), mediaKey(hash));
  await logs.withTimeout(api.put(new fs.PutRequest(new fs.ContractContainer(fs.ContractType.WasmContractV1, contract), Array.from(sealed), new RelatedContractsT(), true)));
  return hash;
}
async function getMedia(hash) {
  try {
    const r = await logs.withTimeout(api.get(new fs.GetRequest(mediaKey(hash), false, false)));
    return Uint8Array.from(r.state);
  } catch { return null; }
}

// Direct messages as ui/src/freenet.ts sendChatMessage writes them: e2e: with the X25519 key two people share.
async function dmSeal(peerEnc, text) {
  const k = await crypto.subtle.importKey("raw", rc.x25519SharedSecret(sk, peerEnc), { name: "AES-GCM" }, false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  return `e2e:${bytesToHex(iv)}:${bytesToHex(new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, k, new TextEncoder().encode(text))))}`;
}
async function dmOpen(peerEnc, sealed) {
  const [, iv, ct] = sealed.split(":");
  const k = await crypto.subtle.importKey("raw", rc.x25519SharedSecret(sk, peerEnc), { name: "AES-GCM" }, false, ["decrypt"]);
  return new TextDecoder().decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: hexToBytes(iv) }, k, hexToBytes(ct)));
}
const dmRoom = (x, y) => (x < y ? `${x}:${y}` : `${y}:${x}`);

const out = await {
  async "dm-send"() {
    const room = dmRoom(me, a.to);
    const id = `msg_${Date.now()}_${Math.random().toString(36).substring(2, 8)}`;
    const timestamp = Date.now();
    const text = await dmSeal(a.to, a.text);
    const sig = bytesToHex(await ed.signAsync(new TextEncoder().encode(`${id}:${room}:${me}:${a.to}:${text}:${timestamp}`), sk));
    await append(`dm/${room}`, { type: "chat", message: { id, room_id: room, sender: me, recipient: a.to, text, timestamp, sig, enc_pub: me, to_enc_pub: a.to } });
    await append(`inbox/${a.to}`, { type: "dm_ref", room });
    return id;
  },
  // Announce another device's key (devices/<me>), as ui/src/freenet.ts announceDevice.
  async "announce-device"() {
    const dk = hexToBytes(a.device_seed);
    await append(`devices/${me}`, { type: "device", enc_pub: bytesToHex(await ed.getPublicKeyAsync(dk)) });
    return true;
  },
  async "dm-read"() {
    const room = dmRoom(me, a.peer);
    await append(`dm/${room}`, { type: "chat_read", room, upto: a.upto });
    await append(`inbox/${a.peer}`, { type: "dm_ref", room });
    return true;
  },
  // The peer's messages to me, decrypted (with `device_seed`: as that device of mine, from its copy).
  async "dm-messages"() {
    const list = [];
    const devSk = a.device_seed ? hexToBytes(a.device_seed) : null;
    const devPk = devSk ? bytesToHex(await ed.getPublicKeyAsync(devSk)) : null;
    for (const e of Object.values(await entries(`dm/${dmRoom(me, a.peer)}`))) {
      const b = JSON.parse(e.body);
      if (b.type !== "chat" || e.author !== a.peer || b.message.recipient !== me) continue;
      let text;
      if (devSk) {
        const copy = b.message.copies?.[devPk];
        const k = copy && (await crypto.subtle.importKey("raw", rc.x25519SharedSecret(devSk, b.message.enc_pub ?? a.peer), { name: "AES-GCM" }, false, ["decrypt"]));
        const [, iv, ct] = (copy ?? "x:00:00").split(":");
        text = copy ? new TextDecoder().decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: hexToBytes(iv) }, k, hexToBytes(ct))) : null;
      } else text = await dmOpen(b.message.enc_pub ?? a.peer, b.message.copies?.[me] ?? b.message.text);
      list.push({ id: b.message.id, text, ts: e.ts });
    }
    return list.sort((x, y) => x.ts - y.ts);
  },
  // Entries of a kind in my DM with `peer`, with their author.
  async "dm-actions"() {
    return Object.values(await entries(`dm/${dmRoom(me, a.peer)}`)).map((e) => ({ author: e.author, ...JSON.parse(e.body) })).filter((b) => b.type === a.type);
  },
  // An attachment: sealed (FEC shards and a manifest past one blob), published, and posted as a token.
  async "send-media"() {
    const plain = Uint8Array.from(Buffer.from(a.b64, "base64"));
    const keyHex = bytesToHex(crypto.getRandomValues(new Uint8Array(32)));
    let hash;
    if (plain.length <= MAX_PLAIN) hash = await putMedia(await sealWithKey(plain, keyHex));
    else {
      const f = encodeFEC(plain, { shardSize: MAX_PLAIN });
      const hashes = [];
      for (const s of f.shards) hashes.push(await putMedia(await sealWithKey(s.data, keyHex)));
      const man = JSON.stringify({ k: f.k, m: f.m, total: f.totalShards, shardSize: f.shardSize, originalSize: f.originalSize, hashes });
      hash = await putMedia(await sealWithKey(new TextEncoder().encode("radica-fec1\n" + man), keyHex));
    }
    let meta = a.kind === "img" ? `${a.w}x${a.h}` : a.kind === "file" ? `${plain.length}:${bytesToHex(new TextEncoder().encode(a.name))}` : `${a.dur}`;
    // A video note's poster frame, sealed with the same key (chatMedia.ts publishSealedWithPoster).
    if (a.poster_b64) meta += `:${await putMedia(await sealWithKey(Uint8Array.from(Buffer.from(a.poster_b64, "base64")), keyHex))}`;
    const token = `[radica-cm1:${a.kind}:${a.mime}:${hash}:${keyHex}:${meta}]`;
    const message = await fl.signPrivateRoomMessage(sk, a.room, a.caption ? `${token}\n${a.caption}` : token, hexToBytes(a.key));
    await append(`room/${a.room}`, { type: "chat", message });
    return message.id;
  },
  // The bytes a token names (base64), following an FEC manifest.
  async "fetch-media"() {
    const plain = await openWithKey(await getMedia(a.hash), a.hash, a.keyHex);
    const head = new TextDecoder().decode(plain.subarray(0, 12));
    if (head !== "radica-fec1\n") return Buffer.from(plain).toString("base64");
    const m = JSON.parse(new TextDecoder().decode(plain.subarray(12)));
    const shards = [];
    for (const [index, h] of m.hashes.entries()) {
      const s = await openWithKey(await getMedia(h), h, a.keyHex);
      if (s) shards.push({ index, data: s });
    }
    return Buffer.from(decodeFEC(shards, m)).toString("base64");
  },
  async pub() { return me; },
  // A group as Radica's createPrivateRoom makes it (ui/src/nativeRooms.ts createNativeRoomDescriptor).
  async create() {
    const id = `privroom_${Date.now()}_${bytesToHex(crypto.getRandomValues(new Uint8Array(16)))}`;
    const key = crypto.getRandomValues(new Uint8Array(32));
    const created_at = Date.now();
    const room = {
      id, creator: me, creator_enc_pub: me, name_encrypted: await rc.encryptWithSymmetricKey(key, a.name),
      members: [me], encrypted_keys: { [me]: await rc.encryptRoomKeyForPeer(sk, me, key) }, created_at,
      sig: bytesToHex(await ed.signAsync(new TextEncoder().encode(`${id}:${me}:${created_at}`), sk)),
      ...(a.channel ? { is_channel: true } : {}),
    };
    await append(`room/${id}`, { type: "private_room", room });
    const link = `#${new URLSearchParams({ join_room: id, name: a.name, key: bytesToHex(key), creator: me, ...(a.channel ? { chan: "1" } : {}) })}`;
    return { room: id, key: bytesToHex(key), link };
  },
  async post() {
    const message = await fl.signPrivateRoomMessage(sk, a.room, a.text, hexToBytes(a.key));
    // As a Viso persona: the message is signed by a delegated app key (the entry still by the persona).
    if (a.app_seed) message.sig = bytesToHex(await ed.signAsync(new TextEncoder().encode(`${message.id}:${a.room}:${me}:privateroom:${a.text}:${message.timestamp}`), hexToBytes(a.app_seed)));
    if (a.reply_to) message.reply_to = a.reply_to;
    await append(`room/${a.room}`, { type: "chat", message });
    return message.id;
  },
  async edit() {
    await append(`room/${a.room}`, { type: "chat_edit", roomId: a.room, messageId: a.id, text: await rc.encryptWithSymmetricKey(hexToBytes(a.key), a.text) });
    return true;
  },
  async delete() {
    await append(`room/${a.room}`, { type: "chat_delete", roomId: a.room, messageId: a.id });
    return true;
  },
  async react() {
    await append(`room/${a.room}`, { type: "chat_react", roomId: a.room, messageId: a.id, emoji: a.emoji, on: a.on ?? true });
    return true;
  },
  async info() {
    await append(`room/${a.room}`, { type: "room_info", roomId: a.room, id: `${Date.now()}`, description_encrypted: await rc.encryptWithSymmetricKey(hexToBytes(a.key), a.text) });
    return true;
  },
  async pin() {
    await append(`room/${a.room}`, { type: "room_pin", roomId: a.room, messageId: a.id });
    return true;
  },
  // Join by invite link, as ui/src/privateRooms.ts joinPrivateRoomByLink.
  async join() {
    const key = hexToBytes(a.key);
    await append(`room/${a.room}`, { type: "room_join", roomId: a.room, encrypted_key: await rc.encryptRoomKeyForPeer(sk, me, key), key_proof: rc.computeRoomJoinProof(key, a.room, me) });
    return true;
  },
  // The creator kicks and rotates the key (privateRooms.ts kickMemberFromPrivateRoom): returns the new key.
  async kick() {
    const room = foldRoom(await entries(`room/${a.room}`), a.room);
    const key = crypto.getRandomValues(new Uint8Array(32));
    const encrypted_keys = {};
    for (const m of room.members.filter((m) => m !== a.target)) encrypted_keys[m] = await rc.encryptRoomKeyForPeer(sk, m, key);
    await append(`room/${a.room}`, { type: "room_kick", roomId: a.room, target: a.target, name_encrypted: await rc.encryptWithSymmetricKey(key, a.name), encrypted_keys });
    return bytesToHex(key);
  },
  // The creator names a moderator (republishes the descriptor).
  async promote() {
    const room = foldRoom(await entries(`room/${a.room}`), a.room);
    room.moderators = [...(room.moderators ?? []), a.member];
    await append(`room/${a.room}`, { type: "private_room", room });
    return true;
  },
  // My current copy of the room key, as Radica opens it.
  async mykey() {
    const room = foldRoom(await entries(`room/${a.room}`), a.room);
    const k = await rc.decryptRoomKey(sk, me, room);
    return k ? bytesToHex(k) : null;
  },
  // Every entry of a kind, with its author and body (for edits, deletes and reactions).
  async actions() {
    return Object.values(await entries(`room/${a.room}`)).map((e) => ({ author: e.author, ...JSON.parse(e.body) })).filter((b) => b.type === a.type);
  },
  // Decrypted chat messages, oldest first.
  async messages() {
    const keys = a.keys.map(hexToBytes);
    const list = [];
    for (const e of Object.values(await entries(`room/${a.room}`))) {
      const b = JSON.parse(e.body);
      if (b.type !== "chat" || b.message?.sender !== e.author) continue;
      let text = null;
      for (const k of keys) text ??= await rc.decryptWithSymmetricKey(k, b.message.text);
      list.push({ id: b.message.id, sender: b.message.sender, text, reply_to: b.message.reply_to ?? null, ts: e.ts });
    }
    return list.sort((x, y) => x.ts - y.ts);
  },
  // "Add Matrix bridge", as ui/src/privateRooms.ts addBridgeToPrivateRoom does it (the creator adding).
  async "add-bridge"() {
    const log = `room/${a.room}`;
    const room = foldRoom(await entries(log), a.room);
    const bridge = a.bridge.toLowerCase();
    const encKey = await rc.encryptRoomKeyForPeer(sk, bridge, hexToBytes(a.key));
    room.encrypted_keys = { ...room.encrypted_keys, [bridge]: encKey };
    if (!room.members.includes(bridge)) room.members = [...room.members, bridge];
    room.bridges = { ...(room.bridges ?? {}), [bridge]: me };
    await append(log, { type: "private_room", room });
    await append(log, { type: "room_bridge", roomId: a.room, on: true, target: bridge, encrypted_key: encKey, inviter_enc_pub: me, net: "matrix" });
    await append(`inbox/${bridge}`, { type: "room_invite", room });
    return true;
  },
  // A persona's profile display name, as Radica reads it (its feed contract).
  async profile() {
    const feed = await logs.getFeed(api, a.pk);
    return feed ? JSON.parse(feed).profile?.display_name ?? null : null;
  },
  async room() { return foldRoom(await entries(`room/${a.room}`), a.room); },
  async entries() { return Object.values(await entries(a.log)).map((e) => ({ ...e, body: JSON.parse(e.body) })); },
}[cmd]();
// Exit once stdout drained: a pipe takes big outputs in pieces.
process.stdout.write(JSON.stringify(out) + "\n", () => process.exit(0));
