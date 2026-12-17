// Link layer: UDP datagrams between neighbours only, each at most MTU bytes, sent at a limited bit rate.
// A message larger than one packet is split into fragments and reassembled by the next hop.
const dgram = require('dgram');
const EventEmitter = require('events');

const HEADER = 10; // 'R' | from (1 byte) | message id (4) | fragment index (2) | fragment count (2)

class Link extends EventEmitter {
    constructor({ id, port, neighbours, mtu, bitrate }) {
        super();
        if (mtu <= HEADER + 8) throw new Error(`MTU ${mtu} is too small`);
        this.id = id;
        this.mtu = mtu;
        this.bitrate = bitrate;
        this.neighbours = neighbours; // id -> { host, port }
        this.down = new Set();
        this.queues = new Map(); // per-neighbour send queue: one radio channel per link
        this.partial = new Map();
        this.nextId = 1;
        this.stats = { packetsOut: 0, packetsIn: 0, bytesOut: 0, bytesIn: 0, messagesOut: 0, messagesIn: 0, controlOut: 0, oversize: 0, dropped: 0 };
        this.sock = dgram.createSocket('udp4');
        this.sock.on('message', (pkt) => this.receive(pkt));
        this.sock.bind(port);
    }

    // Splits a message into packets of at most MTU bytes, each with the 10-byte header.
    packets(message) {
        const data = Buffer.from(JSON.stringify(message));
        const room = this.mtu - HEADER;
        const total = Math.ceil(data.length / room);
        const msgId = this.nextId++ >>> 0;
        const out = [];
        for (let i = 0; i < total; i++) {
            const head = Buffer.alloc(HEADER);
            head.write('R', 0);
            head.write(this.id, 1);
            head.writeUInt32BE(msgId, 2);
            head.writeUInt16BE(i, 6);
            head.writeUInt16BE(total, 8);
            out.push(Buffer.concat([head, data.subarray(i * room, (i + 1) * room)]));
        }
        return out;
    }

    // Control frames (hello, routing) go out at once, ahead of queued data, like a priority queue.
    sendNow(to, message) {
        if (this.down.has(to)) return;
        for (const pkt of this.packets(message)) {
            this.sock.send(pkt, this.neighbours[to].port, this.neighbours[to].host);
            this.stats.controlOut += 1;
        }
    }

    send(to, message) {
        if (!this.neighbours[to]) throw new Error(`${to} is not a neighbour of ${this.id}`);
        if (this.down.has(to)) {
            this.stats.dropped += 1;
            return 0;
        }
        const pkts = this.packets(message);
        const q = this.queues.get(to) || Promise.resolve();
        const done = q.then(async () => {
            for (const pkt of pkts) {
                // Transmission time of this packet on the simulated radio.
                await new Promise((r) => setTimeout(r, (pkt.length * 8 * 1000) / this.bitrate));
                if (this.down.has(to)) { this.stats.dropped += 1; return; }
                this.sock.send(pkt, this.neighbours[to].port, this.neighbours[to].host);
                this.stats.packetsOut += 1;
                this.stats.bytesOut += pkt.length;
            }
            this.stats.messagesOut += 1;
        });
        this.queues.set(to, done);
        return pkts.length;
    }

    receive(pkt) {
        if (pkt.length > this.mtu) {
            this.stats.oversize += 1;
            return;
        }
        if (pkt.toString('latin1', 0, 1) !== 'R') return;
        const from = pkt.toString('latin1', 1, 2);
        if (!this.neighbours[from] || this.down.has(from)) {
            this.stats.dropped += 1;
            return;
        }
        this.stats.packetsIn += 1;
        this.stats.bytesIn += pkt.length;
        const msgId = pkt.readUInt32BE(2);
        const idx = pkt.readUInt16BE(6);
        const total = pkt.readUInt16BE(8);
        const key = `${from}:${msgId}`;
        let entry = this.partial.get(key);
        if (!entry) {
            entry = { parts: new Array(total), got: 0, timer: setTimeout(() => this.partial.delete(key), 15000) };
            this.partial.set(key, entry);
        }
        if (!entry.parts[idx]) {
            entry.parts[idx] = pkt.subarray(HEADER);
            entry.got += 1;
        }
        if (entry.got === total) {
            clearTimeout(entry.timer);
            this.partial.delete(key);
            this.stats.messagesIn += 1;
            let message;
            try { message = JSON.parse(Buffer.concat(entry.parts)); } catch { return; }
            this.emit('message', from, message, total);
        }
    }

    setDown(peer, isDown) {
        if (isDown) this.down.add(peer); else this.down.delete(peer);
    }
}

module.exports = { Link, HEADER };
