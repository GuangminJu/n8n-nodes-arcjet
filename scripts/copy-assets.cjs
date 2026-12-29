const fs = require('node:fs');
const path = require('node:path');

const srcSvg = path.join(__dirname, '..', 'src', 'nodes', 'Arcjet', 'arcjet.svg');
const distSvg = path.join(__dirname, '..', 'dist', 'nodes', 'Arcjet', 'arcjet.svg');

fs.mkdirSync(path.dirname(distSvg), { recursive: true });
fs.copyFileSync(srcSvg, distSvg);
