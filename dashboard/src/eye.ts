import { colors, isDark, type Rgb } from "./theme";
import { SEVERITIES } from "./types";

/**
 * Draws the eye. It is shaded first, and then everything, iris included, is reduced to fine dots like
 * an old engraving. Only the lids and one thin circle are drawn as lines.
 *
 * src/wapt/eye.py draws the same eye as a still image for the saved reports.
 */
const WIDTH = 264;
const HEIGHT = 200;
const CENTER_X = 132;
const CENTER_Y = 101;
const PUPIL = 36;
const IRIS = 60;
const RING = 65;
const FULL = 2 * Math.PI;

const PATTERN = [
  0, 32, 8, 40, 2, 34, 10, 42, 48, 16, 56, 24, 50, 18, 58, 26, 12, 44, 4, 36, 14, 46, 6, 38, 60, 28, 52, 20, 62, 30, 54, 22,
  3, 35, 11, 43, 1, 33, 9, 41, 51, 19, 59, 27, 49, 17, 57, 25, 15, 47, 7, 39, 13, 45, 5, 37, 63, 31, 55, 23, 61, 29, 53, 21,
].map((value) => (value + 0.5) / 64);

const clamp = (value: number) => Math.min(1, Math.max(0, value));
const archAt = (u: number) => Math.max(0, 1 - (u / 122) ** 2) ** 0.72;
const upperLid = (arch: number, open: number) => (13 * (1 - open) - 75 * open) * arch + 3 * (1 - open);
const lowerLid = (arch: number, open: number) => (13 * (1 - open) + 71 * open) * arch + 3 * (1 - open);

/** Everything the eye shows at one moment. */
export interface Look {
  /** 0 is asleep, 1 is wide open. */
  open: number;
  /** How many of each severity. Together they are the iris. */
  counts: number[];
  /** How bright each part is, from 0 to 1. The ones that aren't picked fade. */
  weights: number[];
  /** The number in the pupil. */
  number: number;
  /** How much of the plain gray iris shows, for when nothing was found. */
  plain: number;
}

export const ASLEEP: Look = { open: 0, counts: [0, 0, 0, 0, 0], weights: [1, 1, 1, 1, 1], number: 0, plain: 0 };

/** The parts that stay the same from frame to frame, worked out once per size. */
interface Field {
  pixels: number;
  dot: number;
  columns: number;
  rows: number;
  scale: number;
  arch: Float32Array;
  ray: Float32Array;
  height: Float32Array;
  radius: Float32Array;
  turn: Float32Array;
  fiber: Float32Array;
  dots: OffscreenCanvas;
  image: ImageData;
}

function makeField(pixels: number): Field {
  const dot = devicePixelRatio >= 1.75 ? 2 : 1;
  const columns = Math.floor(pixels / dot);
  const scale = WIDTH / columns;
  const rows = Math.floor(HEIGHT / scale);
  const size = columns * rows;
  const [arch, ray, height, radius, turn, fiber] = Array.from({ length: 6 }, () => new Float32Array(size)) as [
    Float32Array, Float32Array, Float32Array, Float32Array, Float32Array, Float32Array,
  ];
  for (let y = 0, i = 0; y < rows; y++) {
    for (let x = 0; x < columns; x++, i++) {
      const u = x * scale - CENTER_X;
      const v = y * scale - CENTER_Y;
      const r = Math.hypot(u, v);
      const around = Math.atan2(v, u);
      const t = (Math.atan2(u, -v) / FULL + 1) % 1; // a clock hand: 0 at the top, going right
      const angle = t * FULL;
      arch[i] = archAt(u);
      height[i] = v;
      radius[i] = r;
      turn[i] = t;
      fiber[i] = 0.5 + 0.3 * Math.sin(angle * 74 + Math.sin(r * 0.35) * 0.8) + 0.2 * Math.sin(angle * 131 + r * 0.12);
      const far = clamp((1.02 - Math.hypot(u / 131, v / 99)) / 0.62);
      const onRay = Math.abs(Math.sin(around * 60)) > 0.5 + 0.35 * (1 - far);
      ray[i] = onRay ? far * (0.6 + 0.4 * Math.sin(around * 15) ** 2) * 1.05 : 0;
    }
  }
  const dots = new OffscreenCanvas(columns, rows);
  const image = dots.getContext("2d")!.createImageData(columns, rows);
  return { pixels, dot, columns, rows, scale, arch, ray, height, radius, turn, fiber, dots, image };
}

const pack = ([r, g, b]: Rgb) => (255 << 24) | (b << 16) | (g << 8) | r;
const css = ([r, g, b]: Rgb) => `rgb(${r} ${g} ${b})`;

export class Eye {
  look: Look = ASLEEP;
  private field: Field | null = null;
  private frame = 0;
  private ink = this.readInk();

  constructor(
    private canvas: HTMLCanvasElement,
    /** Called with every frame, so the number in the middle can keep up. */
    private onDraw: (look: Look) => void,
  ) {}

  private readInk() {
    const read = colors("eye-ink", "eye-lid", "eye-dark", "eye-plain", ...SEVERITIES);
    return {
      dark: isDark(),
      line: css(read["eye-lid"]),
      ink: pack(read["eye-ink"]),
      pupil: pack(read["eye-dark"]),
      plain: pack(read["eye-plain"]),
      parts: SEVERITIES.map((name) => pack(read[name])),
    };
  }

  /** The colors or the size changed. */
  refresh() {
    this.ink = this.readInk();
    this.draw();
  }

  stop() {
    cancelAnimationFrame(this.frame);
  }

  /** Move to a new look. Nothing is drawn after it gets there, so a still page uses no processor time. */
  moveTo(to: Look, time: number) {
    this.stop();
    const from = this.look;
    const start = performance.now();
    const mix = (a: number, b: number, k: number) => a + (b - a) * k;
    const step = (now: number) => {
      const passed = time > 0 ? clamp((now - start) / time) : 1;
      const k = 1 - (1 - passed) ** 3;
      this.look = {
        open: mix(from.open, to.open, k),
        counts: to.counts.map((value, i) => mix(from.counts[i]!, value, k)),
        weights: to.weights.map((value, i) => mix(from.weights[i]!, value, k)),
        number: mix(from.number, to.number, k),
        plain: mix(from.plain, to.plain, k),
      };
      this.draw();
      if (passed < 1) this.frame = requestAnimationFrame(step);
    };
    step(start);
  }

  /** Which part of the iris is at this spot on the screen, or -1. */
  partAt(clientX: number, clientY: number): number {
    const box = this.canvas.getBoundingClientRect();
    const u = ((clientX - box.left) / box.width) * WIDTH - CENTER_X;
    const v = ((clientY - box.top) / box.height) * HEIGHT - CENTER_Y;
    const r = Math.hypot(u, v);
    if (r < PUPIL || r > IRIS) return -1;
    const ends = this.ends();
    const turn = (Math.atan2(u, -v) / FULL + 1) % 1;
    return ends.at(-1)! > 0 ? ends.findIndex((end) => turn < end) : -1;
  }

  /** Where each part of the iris ends, as a share of a full turn. */
  private ends(): number[] {
    const total = this.look.counts.reduce((a, b) => a + b, 0);
    let sum = 0;
    return this.look.counts.map((value) => (sum += total > 0 ? value / total : 0));
  }

  draw() {
    const { canvas, look, ink } = this;
    this.onDraw(look);
    const pixels = Math.round(canvas.clientWidth * devicePixelRatio);
    if (!pixels) return;
    if (this.field?.pixels !== pixels) this.field = makeField(pixels);
    const field = this.field!;
    this.shade(field);
    const width = field.columns * field.dot;
    const height = field.rows * field.dot;
    if (canvas.width !== width || canvas.height !== height) {
      canvas.width = width;
      canvas.height = height;
    }
    const pen = canvas.getContext("2d")!;
    pen.setTransform(1, 0, 0, 1, 0, 0);
    pen.clearRect(0, 0, width, height);
    pen.imageSmoothingEnabled = false;
    pen.drawImage(field.dots, 0, 0, width, height);

    // The lids and the circle around the iris.
    const zoom = field.dot / field.scale;
    pen.setTransform(zoom, 0, 0, zoom, CENTER_X * zoom, CENTER_Y * zoom);
    const edge = (lid: typeof upperLid, from: number, to: number) => {
      const step = Math.sign(to - from) * 2;
      for (let u = from; u !== to + step; u += step) pen.lineTo(u, lid(archAt(u), look.open));
    };
    pen.strokeStyle = ink.line;
    pen.lineJoin = "round";
    pen.save();
    pen.beginPath();
    edge(upperLid, -122, 122);
    edge(lowerLid, 122, -122);
    pen.clip();
    pen.lineWidth = 1.1;
    pen.beginPath();
    pen.arc(0, 0, RING, 0, FULL);
    pen.stroke();
    pen.restore();
    const crease: typeof upperLid = (arch, open) => upperLid(arch, open) - 9 * arch ** 0.8;
    for (const [lid, thickness] of [[upperLid, 2.6], [lowerLid, 1.5], [crease, 1]] as const) {
      pen.lineWidth = thickness;
      pen.beginPath();
      edge(lid, -122, 122);
      pen.stroke();
    }
  }

  /** Shade every spot, then keep a dot only where the shade beats the pattern. */
  private shade(field: Field) {
    const { look, ink } = this;
    const { columns, rows, arch, ray, height, radius, turn, fiber, image } = field;
    const { open, weights } = look;
    const total = look.counts.reduce((a, b) => a + b, 0);
    const ends = this.ends();
    const out = new Uint32Array(image.data.buffer);
    const fibers = (i: number, r: number, edge: number, weight: number) => {
      const across = (r - PUPIL) / (edge - PUPIL);
      const soft = Math.min(1, across * 3.2, (1 - across) * 4 + 0.25);
      return ((0.34 + 0.62 * fiber[i]!) * (0.35 + 0.65 * soft) + 0.06) * weight;
    };
    for (let y = 0, i = 0; y < rows; y++) {
      for (let x = 0; x < columns; x++, i++) {
        const bend = arch[i]!;
        const v = height[i]!;
        const r = radius[i]!;
        let shade = 0;
        let color = ink.ink;
        let empty = 0; // see-through, or the dark of the iris and pupil
        const above = upperLid(bend, open) - v;
        const below = v - lowerLid(bend, open);
        if (bend <= 0) shade = ray[i]!;
        else if (above >= 0 || below >= 0) shade = (above >= 0 ? above > 17 : below > 8) ? ray[i]! : 0;
        else if (r < RING) {
          empty = ink.pupil;
          if (r > PUPIL && r < IRIS) {
            color = ink.plain;
            shade = Math.max(0.16 * (1 - look.plain), fibers(i, r, IRIS, look.plain));
            if (total > 0) {
              const t = turn[i]!;
              const found = ends.findIndex((end) => t < end);
              const part = found < 0 ? ends.length - 1 : found;
              const start = part ? ends[part - 1]! : 0;
              const end = ends[part]!;
              const weight = weights[part]!;
              const edge = PUPIL + (IRIS - PUPIL) * (0.32 + 0.68 * weight);
              const gap = Math.min(t - start, end - t) * FULL * r;
              color = ink.parts[part]!;
              shade = r < edge && (gap > 1.1 || end - start > 0.999) ? fibers(i, r, edge, (0.4 + 0.6 * weight) * Math.min(1, total)) : 0;
            }
          }
        } else {
          const depth = Math.min(1, -above / 30);
          const wave = 0.6 + 0.4 * Math.sin(v * 2.1);
          if (ink.dark) shade = 0.1 + 0.34 * depth * wave;
          else {
            const corner = clamp((bend - 0.12) / 0.6);
            shade = (0.44 * (1 - depth) ** 1.6 + 0.34 * (1 - corner) ** 1.5 + 0.05) * (0.7 + 0.3 * wave);
          }
        }
        out[i] = shade > PATTERN[(y & 7) * 8 + (x & 7)]! ? color : empty;
      }
    }
    field.dots.getContext("2d")!.putImageData(image, 0, 0);
  }
}
