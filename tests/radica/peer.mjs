// A Radica peer for maplesyrup's e2e tests, built only from Radica's own code (scobru/radica attester/ and shared/),
// so the bridge is checked against Radica, not against itself.
// Usage: RADICA=<radica tree with attester/node_modules> NODE_WS=ws://… APP=<app path> node peer.mjs <command> '<json>'
// Prints one JSON value. Seeds are 64 hex (an Ed25519 secret key).
const R = process.env.RADICA;
const ed = await import(`${R}/attester/node_modules/@noble/ed25519/index.js`);
const core = await import(`${R}/attester/src/core.js`);
const rc = await import(`${R}/attester/src/roomCrypto.js`);
const fl = await import(`${R}/attester/src/freenetLog.js`);
const { foldRoom } = await import(`${R}/shared/roomFold.js`);
const { bytesToHex, hexToBytes } = await import(`${R}/attester/src/core.js`);

const [cmd, argJson] = process.argv.slice(2);
const a = JSON.parse(argJson ?? "{}");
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

const out = await {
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
console.log(JSON.stringify(out));
process.exit(0);
