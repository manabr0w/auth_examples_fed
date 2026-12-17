// Sends one datagram larger than the MTU to a node, as if a neighbour ignored the radio limit.
// Usage: node rgr/oversize.js <node> <bytes>
const dgram = require('dgram');
const fs = require('fs');
const path = require('path');

const topo = JSON.parse(fs.readFileSync(path.join(__dirname, 'topology.json'), 'utf8'));
const [node = 'C', size = '200'] = process.argv.slice(2);
const sender = Object.keys(topo.nodes).find((n) => n !== node && topo.links.some((l) => l.includes(n) && l.includes(node)));
const pkt = Buffer.concat([Buffer.from(`R${sender}`), Buffer.alloc(Number(size) - 2)]);
const sock = dgram.createSocket('udp4');
sock.send(pkt, topo.nodes[node].port, process.env.HOST || '127.0.0.1', () => {
    console.log(`sent ${pkt.length}-byte datagram to node ${node} as ${sender} (MTU ${topo.mtu})`);
    sock.close();
});
