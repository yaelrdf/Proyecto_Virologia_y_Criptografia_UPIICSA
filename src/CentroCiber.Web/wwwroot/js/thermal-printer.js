// Impresión de tickets en una impresora térmica YHK (58 mm) por Web Bluetooth.
// Protocolo basado en joshmcarthur/yhk-mini-printer (MIT): servicio BLE ISSC Transparent UART,
// ESC @ + GS v 0 (raster de 1 bit, 384 puntos de ancho), bloques de 182 bytes con pausa entre ellos.
// El texto se dibuja en un canvas (los comandos de texto ESC/POS no son fiables en estas impresoras).

const SERVICE = "49535343-fe7d-4ae5-8fa9-9fafd205e455";
const WRITE = "49535343-8841-43f4-a8d4-ecbe34729bb3";
const WIDTH = 384;
const CHUNK = 182;
const FLUSH_MS = 1500;
const MAX_CHARS = 4000;
const DOTS_PER_MM = 8;
const DEFAULT_FEED_MM = 10;

/** Avance final en mm (0–40, 10 por omisión) para que el ticket llegue a la cuchilla. */
export function feedMmOf(value) {
  const n = Number(value);
  return Number.isFinite(n) && value !== null && value !== "" ? Math.max(0, Math.min(40, Math.round(n))) : DEFAULT_FEED_MM;
}

let device = null;
let characteristic = null;
let manualDisconnect = false;
let reconnecting = false;
const listeners = new Set();

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export function isSupported() {
  return typeof navigator !== "undefined" && !!navigator.bluetooth && window.isSecureContext === true;
}

export function unsupportedReason() {
  if (typeof navigator === "undefined" || !navigator.bluetooth) {
    return "Este navegador no tiene Web Bluetooth: usa Chrome o Edge.";
  }
  if (!window.isSecureContext) {
    return "Web Bluetooth solo funciona en http://localhost:5008 o con HTTPS: abre la interfaz en la laptop del nodo.";
  }
  return "";
}

export function connectedName() {
  return device && device.gatt && device.gatt.connected ? device.name || "YHK" : null;
}

/** Estado para la interfaz: nombre si está conectada, "…" si se está reconectando, nulo si no hay impresora. */
function state() {
  return connectedName() ?? (reconnecting ? "…" : null);
}

function notify() {
  const s = state();
  for (const ref of listeners) {
    ref.invokeMethodAsync("OnPrinterChanged", s).catch(() => listeners.delete(ref));
  }
}

/** Los componentes Blazor se suscriben para enterarse al instante de conexiones y desconexiones. */
export function subscribe(dotnetRef) {
  listeners.add(dotnetRef);
  return state();
}

export function unsubscribe(dotnetRef) {
  listeners.delete(dotnetRef);
}

/** Mantener la conexión: ante una desconexión no pedida, reintenta 3 veces (1, 3 y 7 s) sin otro gesto. */
async function onDisconnected() {
  characteristic = null;
  if (manualDisconnect || !device) {
    notify();
    return;
  }
  reconnecting = true;
  notify();
  for (const wait of [1000, 3000, 7000]) {
    await sleep(wait);
    if (manualDisconnect || !device) {
      break;
    }
    try {
      await ensureCharacteristic();
      break;
    } catch {
      // Sigue intentando.
    }
  }
  reconnecting = false;
  notify();
}

function adopt(newDevice) {
  if (device && device !== newDevice) {
    device.removeEventListener("gattserverdisconnected", onDisconnected);
  }
  device = newDevice;
  device.removeEventListener("gattserverdisconnected", onDisconnected);
  device.addEventListener("gattserverdisconnected", onDisconnected);
  characteristic = null;
  manualDisconnect = false;
}

/** Tras recargar la página: recupera una YHK ya autorizada sin el selector (si el navegador lo permite). */
export async function restore(namePrefix) {
  if (connectedName() || !isSupported() || typeof navigator.bluetooth.getDevices !== "function") {
    return state();
  }
  try {
    const known = (await navigator.bluetooth.getDevices()).find((d) => (d.name || "").startsWith(namePrefix || "YHK"));
    if (known) {
      adopt(known);
      await ensureCharacteristic();
    }
  } catch {
    // Mejor esfuerzo: si no se puede, el usuario pulsa «Conectar».
  }
  notify();
  return state();
}

export function disconnect() {
  manualDisconnect = true;
  characteristic = null;
  if (device && device.gatt && device.gatt.connected) {
    device.gatt.disconnect();
  }
  notify();
}

async function ensureCharacteristic() {
  if (characteristic && device && device.gatt.connected) {
    return characteristic;
  }
  if (!device) {
    throw new Error("Conecta la impresora en la barra inferior (🖨).");
  }
  const server = await device.gatt.connect();
  let service;
  try {
    service = await server.getPrimaryService(SERVICE);
  } catch {
    throw new Error("La impresora no expone el servicio esperado (ISSC). ¿Es una YHK compatible?");
  }
  characteristic = await service.getCharacteristic(WRITE);
  return characteristic;
}

export async function connect(namePrefix) {
  if (!isSupported()) {
    throw new Error(unsupportedReason());
  }
  try {
    device = await navigator.bluetooth.requestDevice({
      filters: [{ namePrefix: namePrefix || "YHK" }],
      optionalServices: [SERVICE],
    });
  } catch (e) {
    if (e && e.name === "NotFoundError") {
      throw new Error("No se eligió ninguna impresora.");
    }
    if (e && e.name === "SecurityError") {
      throw new Error(unsupportedReason() || "El navegador bloqueó Web Bluetooth.");
    }
    throw e;
  }
  adopt(device);
  await ensureCharacteristic();
  notify();
  return device.name || "YHK";
}

/** Limpia el texto para ahorrar papel: sin controles, sin espacios finales, sin líneas en blanco repetidas. */
export function cleanText(text) {
  let t = String(text ?? "").replace(/\r\n?/g, "\n").replace(/\t/g, "    ");
  // eslint-disable-next-line no-control-regex
  t = t.replace(/[\u0000-\u0009\u000B-\u001F\u007F]/g, "");
  t = t.split("\n").map((l) => l.replace(/\s+$/, "")).join("\n");
  t = t.replace(/\n{3,}/g, "\n\n").replace(/^\n+|\n+$/g, "");
  if (t.length > MAX_CHARS) {
    t = t.slice(0, MAX_CHARS) + "\n… (recortado)";
  }
  return t;
}

/** Ajuste por palabra al ancho del canvas; corta palabras más largas que una línea. */
function wrap(ctx, text, width) {
  const out = [];
  for (const paragraph of text.split("\n")) {
    if (paragraph === "") {
      out.push("");
      continue;
    }
    let line = "";
    for (const word of paragraph.split(/(\s+)/)) {
      const candidate = line + word;
      if (ctx.measureText(candidate).width <= width) {
        line = candidate;
        continue;
      }
      if (line.trim() !== "") {
        out.push(line.replace(/\s+$/, ""));
      }
      line = word.replace(/^\s+/, "");
      while (ctx.measureText(line).width > width) {
        let cut = line.length - 1;
        while (cut > 1 && ctx.measureText(line.slice(0, cut)).width > width) {
          cut--;
        }
        out.push(line.slice(0, cut));
        line = line.slice(cut);
      }
    }
    out.push(line.replace(/\s+$/, ""));
  }
  return out;
}

/** Dibuja el ticket: encabezado pequeño, línea divisoria y el texto, recortado a la altura exacta. */
export function renderTicket(opts) {
  const headerPx = 16;
  const fontPx = Math.max(12, Math.min(32, Number(opts.fontPx) || 20));
  const header = (opts.lines || []).filter((l) => l);
  const body = cleanText(opts.text);

  const measure = document.createElement("canvas").getContext("2d");
  measure.font = `bold ${headerPx}px sans-serif`;
  const headerLines = header.flatMap((l) => wrap(measure, l, WIDTH));
  measure.font = `bold ${fontPx}px monospace`;
  const bodyLines = wrap(measure, body, WIDTH);

  const headerLine = Math.ceil(headerPx * 1.2);
  const bodyLine = Math.ceil(fontPx * 1.15);
  const height = headerLines.length * headerLine + 5 + bodyLines.length * bodyLine;

  const canvas = document.createElement("canvas");
  canvas.width = WIDTH;
  canvas.height = Math.max(1, height);
  const ctx = canvas.getContext("2d");
  ctx.fillStyle = "#fff";
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = "#000";
  ctx.textBaseline = "top";
  let y = 0;
  ctx.font = `bold ${headerPx}px sans-serif`;
  for (const l of headerLines) {
    ctx.fillText(l, 0, y);
    y += headerLine;
  }
  y += 2;
  ctx.fillRect(0, y, WIDTH, 1);
  y += 3;
  ctx.font = `bold ${fontPx}px monospace`;
  for (const l of bodyLines) {
    ctx.fillText(l, 0, y);
    y += bodyLine;
  }

  if (opts.rotate180) {
    const rotated = document.createElement("canvas");
    rotated.width = canvas.width;
    rotated.height = canvas.height;
    const r = rotated.getContext("2d");
    r.translate(canvas.width, canvas.height);
    r.rotate(Math.PI);
    r.drawImage(canvas, 0, 0);
    return rotated;
  }
  return canvas;
}

/**
 * ESC @ + GS v 0 (1 bit, MSB = píxel izquierdo, 1 = negro). El avance final se agrega como filas blancas dentro
 * del raster (algunas YHK ignoran ESC d), más ESC d 3 y dos LF de respaldo.
 */
export function encodeCanvas(canvas, feedMm) {
  const ctx = canvas.getContext("2d");
  const { width } = canvas;
  const contentHeight = canvas.height;
  const height = contentHeight + feedMmOf(feedMm) * DOTS_PER_MM;
  const pixels = ctx.getImageData(0, 0, width, contentHeight).data;
  const widthBytes = Math.ceil(width / 8);
  const bitmap = new Uint8Array(widthBytes * height);
  for (let y = 0; y < contentHeight; y++) {
    for (let x = 0; x < width; x++) {
      const i = (y * width + x) * 4;
      const lum = 0.299 * pixels[i] + 0.587 * pixels[i + 1] + 0.114 * pixels[i + 2];
      if (lum < 128) {
        bitmap[y * widthBytes + (x >> 3)] |= 1 << (7 - (x & 7));
      }
    }
  }
  const header = [0x1b, 0x40, 0x1d, 0x76, 0x30, 0x00, widthBytes & 0xff, widthBytes >> 8, height & 0xff, height >> 8];
  const tail = [0x1b, 0x64, 0x03, 0x0a, 0x0a];
  const out = new Uint8Array(header.length + bitmap.length + tail.length);
  out.set(header, 0);
  out.set(bitmap, header.length);
  out.set(tail, header.length + bitmap.length);
  return out;
}

/** Dibuja, codifica y envía el ticket. Devuelve bytes enviados y altura en mm (8 puntos/mm). */
export async function printTicket(opts) {
  return send(renderTicket(opts), opts);
}

/** Texto de la página de prueba: acentos, signos y dígitos. */
export const TEST_TEXT = "ñ á é í ó ú ü ¿¡ 0123456789\nABCDEFGHIJ abcdefghij";

/** Dibuja la página de prueba (encabezado de estado, muestra de caracteres y una barra negra de 4 px). */
export function renderTest(opts) {
  const ticket = renderTicket({ ...opts, text: TEST_TEXT, rotate180: false });
  const canvas = document.createElement("canvas");
  canvas.width = ticket.width;
  canvas.height = ticket.height + 8;
  const ctx = canvas.getContext("2d");
  ctx.fillStyle = "#fff";
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.drawImage(ticket, 0, 0);
  ctx.fillStyle = "#000";
  ctx.fillRect(0, ticket.height + 4, canvas.width, 4);
  if (!opts.rotate180) {
    return canvas;
  }
  const rotated = document.createElement("canvas");
  rotated.width = canvas.width;
  rotated.height = canvas.height;
  const r = rotated.getContext("2d");
  r.translate(canvas.width, canvas.height);
  r.rotate(Math.PI);
  r.drawImage(canvas, 0, 0);
  return rotated;
}

export async function printTest(opts) {
  return send(renderTest(opts), opts);
}

async function send(canvas, opts) {
  const ch = await ensureCharacteristic();
  const feedMm = feedMmOf(opts.feedMm);
  const job = encodeCanvas(canvas, feedMm);
  const delay = Math.max(20, Math.min(200, Number(opts.chunkDelayMs) || 40));
  for (let i = 0; i < job.length; i += CHUNK) {
    await ch.writeValueWithoutResponse(job.subarray(i, i + CHUNK));
    if (i + CHUNK < job.length) {
      await sleep(delay);
    }
  }
  await sleep(FLUSH_MS);
  return { bytes: job.length, heightMm: Math.round(canvas.height / DOTS_PER_MM) + feedMm };
}

export function loadSettings() {
  try {
    return JSON.parse(localStorage.getItem("atalaya.thermal") || "{}");
  } catch {
    return {};
  }
}

export function saveSettings(settings) {
  try {
    localStorage.setItem("atalaya.thermal", JSON.stringify(settings));
  } catch {
    // Sin almacenamiento local: se usan los valores por omisión.
  }
}
