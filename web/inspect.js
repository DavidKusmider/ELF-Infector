'use strict';
const byId = id => document.getElementById(id);
const root = document.documentElement;
const input = byId('file');
let selection = 0;

byId('theme').onclick = event => {
  const light = root.dataset.theme === 'dark';
  root.dataset.theme = light ? 'light' : 'dark';
  event.currentTarget.textContent = light ? '☾' : '☼';
  event.currentTarget.setAttribute('aria-label', `Switch to ${light ? 'dark' : 'light'} theme`);
};
for (const button of document.querySelectorAll('[data-open]')) {
  button.onclick = () => byId(button.dataset.open).showModal();
}

function headerCount(buffer, size) {
  const view = new DataView(buffer);
  const word = offset => view.getUint16(offset, true);
  if (view.byteLength !== 64 || view.getUint32(0) !== 0x7f454c46) {
    throw Error('Expected a complete 64-byte ELF header.');
  }
  if (view.getUint8(4) !== 2 || view.getUint8(5) !== 1 || word(18) !== 62) {
    throw Error('Choose a little-endian x86-64 ELF64 file.');
  }
  if (view.getUint8(6) !== 1 || view.getUint32(20, true) !== 1 || word(52) !== 64) {
    throw Error('Unsupported ELF version or header size.');
  }
  const count = word(56);
  if (count === 65535) throw Error('Extended header counts are not supported.');
  const offset = view.getBigUint64(32, true);
  if (count && (word(54) !== 56 || offset < 64n || offset + BigInt(count * 56) > BigInt(size))) {
    throw Error('The program header table has an invalid size or location.');
  }
  return count;
}

function show(name, size, count, message = '') {
  byId('name').textContent = name;
  byId('size').textContent = size;
  byId('count').textContent = count;
  byId('facts').hidden = Boolean(message);
  byId('message').textContent = message;
  byId('message').hidden = !message;
}
byId('sample').onclick = () => {
  selection++;
  show('/usr/bin/ls', 'Sample · 158,632 B', 14);
  document.querySelector('article').scrollIntoView({block: 'center'});
};
byId('open').onclick = () => input.click();
input.onchange = async () => {
  const file = input.files[0];
  if (!file) return;
  input.value = '';
  const token = ++selection;
  const size = `${file.size.toLocaleString('en-US')} B`;
  try {
    const header = await file.slice(0, 64).arrayBuffer();
    if (token !== selection) return;
    show(file.name, size, headerCount(header, file.size));
  } catch (error) {
    if (token !== selection) return;
    show(file.name, size, '', error.message || 'Could not read this file.');
  }
  document.querySelector('article').scrollIntoView({block: 'nearest'});
};
