import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const webCryptoDir = path.join(rootDir, 'Web', 'scripts', 'crypto');
const extCryptoDir = path.join(__dirname, 'crypto');
const webFontsDir = path.join(rootDir, 'Web', 'static', 'fonts');
const extFontsDir = path.join(__dirname, 'fonts');
const webStaticDir = path.join(rootDir, 'Web', 'static');
const extIconsDir = path.join(__dirname, 'icons');

for (const dir of [extCryptoDir, extFontsDir, extIconsDir]) {
  fs.mkdirSync(dir, { recursive: true });
}

for (const file of fs.readdirSync(webCryptoDir)) {
  if (!file.endsWith('.js')) continue;
  fs.copyFileSync(path.join(webCryptoDir, file), path.join(extCryptoDir, file));
}

for (const font of ['geist.woff2', 'geist-mono.woff2']) {
  fs.copyFileSync(path.join(webFontsDir, font), path.join(extFontsDir, font));
}

const iconMap = {
  'favicon-16x16.png': 'favicon-16x16.png',
  'favicon-32x32.png': 'favicon-32x32.png',
  'apple-touch-icon.png': 'icon-180.png',
  'android-chrome-192x192.png': 'icon-192.png',
  'android-chrome-512x512.png': 'icon-512.png',
  'icon.svg': 'icon.svg',
  'mark.svg': 'mark.svg'
};

for (const [srcName, dstName] of Object.entries(iconMap)) {
  const src = path.join(webStaticDir, srcName);
  if (fs.existsSync(src)) {
    fs.copyFileSync(src, path.join(extIconsDir, dstName));
  }
}

const brandkitIcons = 'C:\\Users\\Dhruval\\Downloads\\token-v2-brandkit-final\\icons';
const brandkitFavicons = 'C:\\Users\\Dhruval\\Downloads\\token-v2-brandkit-final\\favicons';
const optionalBrandkitCopies = [
  [path.join(brandkitIcons, 'icon-128.png'), path.join(extIconsDir, 'icon-128.png')],
  [path.join(brandkitFavicons, 'favicon-48x48.png'), path.join(extIconsDir, 'favicon-48x48.png')]
];

for (const [src, dst] of optionalBrandkitCopies) {
  if (fs.existsSync(src)) {
    fs.copyFileSync(src, dst);
  }
}

console.log('Synced crypto core, Geist fonts, and brandkit icons into Extention/');
