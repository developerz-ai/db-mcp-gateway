// Draws the gate, the database behind it and the question's dots in flight.

import {
  type Layout,
  type Palette,
  dot,
  ease,
  insideKeyhole,
  scatter,
} from './dots';
import type {Moment} from './stageTimeline';

type Geometry = {
  width: number;
  height: number;
  scale: number;
  pitch: number;
  gate: {x: number; y: number; depth: number; height: number; thickness: number};
  database: {x: number; radius: number; height: number};
  /** Where a question's dots come from. */
  entry: {x: number; y: number};
  /** Dot size of the gate's face, the gate's edge and the database. */
  dotScale: {face: number; edge: number; database: number};
  particles: number;
};

const GEOMETRY: Record<Layout, Geometry> = {
  wide: {
    width: 1328,
    height: 560,
    scale: 1,
    pitch: 11,
    gate: {x: 690, y: 292, depth: 380, height: 420, thickness: 48},
    database: {x: 1168, radius: 104, height: 270},
    entry: {x: 420, y: 284},
    dotScale: {face: 1, edge: 1, database: 1},
    particles: 150,
  },
  compact: {
    width: 350,
    height: 330,
    scale: 0.56,
    pitch: 8,
    gate: {x: 122, y: 168, depth: 176, height: 262, thickness: 22},
    database: {x: 306, radius: 38, height: 150},
    entry: {x: 0, y: 168},
    dotScale: {face: 0.72, edge: 0.75, database: 0.7},
    particles: 60,
  },
};

/** The gate stands at an angle: a step along its depth moves this far on screen. */
const SKEW_X = 0.74;
const SKEW_Y = 0.3;

/** The glow is full this far from the keyhole's middle, and gone at the reach. */
const GLOW_FULL = 60;
const GLOW_REACH = 152;

type LitDot = {x: number; y: number; light: number};
type FaceDot = LitDot & {rim: boolean; fromCentre: number};
type DatabaseDot = LitDot & {disk: number};
type Particle = {
  delay: number;
  lane: number;
  spread: number;
  depth: number;
  size: number;
};
type Spark = {
  x: number;
  y: number;
  radius: number;
  alpha: number;
  brass: boolean;
};

export type StageModel = {
  geometry: Geometry;
  /** The gate's face: `rest` is out of the glow's reach, only a refusal moves it. */
  face: FaceDot[];
  rest: FaceDot[];
  hole: FaceDot[];
  edge: LitDot[];
  database: DatabaseDot[];
  particles: Particle[];
};

export function buildStage(layout: Layout): StageModel {
  const geometry = GEOMETRY[layout];
  const {gate, database, pitch, scale} = geometry;
  const halfDepth = gate.depth / 2;
  const halfHeight = gate.height / 2;
  const model: StageModel = {
    geometry,
    face: [],
    rest: [],
    hole: [],
    edge: [],
    database: [],
    particles: [],
  };

  for (let v = -halfHeight, row = 0; v <= halfHeight; v += pitch, row++) {
    for (let z = -halfDepth; z <= halfDepth; z += pitch) {
      const inside = insideKeyhole(z, v, scale, 0);
      const fromCentre = Math.hypot(z, v);
      const list = fromCentre < GLOW_REACH * scale ? model.face : model.rest;
      const across = z / gate.depth + 0.5;
      const down = v / gate.height + 0.5;
      const falloff = Math.hypot(across - 0.18, (down - 0.12) * 0.95) * 0.85;
      const light = 0.92 - falloff + scatter(row * 97 + z) * 0.1;
      (inside ? model.hole : list).push({
        x: gate.x + z * SKEW_X,
        y: gate.y + v + z * SKEW_Y,
        light: Math.max(0, Math.min(1, light)),
        rim: !inside && insideKeyhole(z, v, scale, pitch * 1.15),
        fromCentre,
      });
    }
  }

  const step = pitch * 0.8;
  for (let v = -halfHeight; v <= halfHeight; v += pitch) {
    for (let x = step; x <= gate.thickness; x += step) {
      model.edge.push({
        x: gate.x + halfDepth * SKEW_X + x,
        y: gate.y + v + halfDepth * SKEW_Y,
        light: 0.2 + 0.16 * (1 - x / gate.thickness),
      });
    }
  }
  for (let z = -halfDepth; z <= halfDepth; z += pitch) {
    for (let x = step; x <= gate.thickness; x += step) {
      model.edge.push({
        x: gate.x + z * SKEW_X + x,
        y: gate.y - halfHeight + z * SKEW_Y,
        light: 0.5,
      });
    }
  }

  const {radius} = database;
  const lidHeight = radius * 0.3;
  const top = gate.y - database.height / 2;
  const diskHeight = database.height / 3;
  for (let disk = 0; disk < 3; disk++) {
    const from = top + disk * diskHeight;
    for (let y = from; y <= from + diskHeight - pitch * 1.7; y += pitch) {
      for (let x = -radius; x <= radius + 0.1; x += pitch) {
        const curve = Math.sqrt(Math.max(0, 1 - (x / radius) ** 2));
        model.database.push({
          x: database.x + x,
          y: y + lidHeight * curve,
          light: Math.max(0.08, 0.78 - Math.abs(x / radius + 0.42) * 0.62),
          disk,
        });
      }
    }
  }
  for (let y = -lidHeight; y <= lidHeight; y += pitch * 0.62) {
    for (let x = -radius; x <= radius; x += pitch) {
      if ((x / radius) ** 2 + (y / lidHeight) ** 2 < 0.98) {
        model.database.push({
          x: database.x + x,
          y: top + y - pitch * 0.7,
          light: 0.9,
          disk: 0,
        });
      }
    }
  }

  for (let i = 0; i < geometry.particles; i++) {
    model.particles.push({
      delay: scatter(i) * 0.95,
      lane: scatter(i + 200),
      spread: scatter(i + 400),
      depth: scatter(i + 600),
      size: scatter(i + 800),
    });
  }
  return model;
}

/** The question's dots at this moment, split by which side of the gate they are on. */
function sparksAt(
  {geometry, particles}: StageModel,
  moment: Moment,
): {behind: Spark[]; front: Spark[]} {
  const {gate, database, entry, scale} = geometry;
  const {time, passesAt, stoppedAt, returnsAt, releasedAt} = moment;
  const databaseEdge = database.x - database.radius - 6;
  const dotSize = 0.6 + 0.4 * scale;
  const behind: Spark[] = [];
  const front: Spark[] = [];

  for (const p of particles) {
    const laneY = gate.y + (p.lane - 0.5) * 34 * scale;
    const entryY = entry.y + (p.spread - 0.5) * 26 * scale;
    const databaseY = (p.depth - 0.5) * database.height * 0.7;
    // Each dot drags two smaller, fainter copies of itself.
    const add = (
      x: number,
      y: number,
      size: number,
      tail: number,
      alpha: number,
      brass: boolean,
    ) =>
      (x > gate.x ? behind : front).push({
        x,
        y,
        radius: (size + p.size * 1.7) * (1 - tail * 0.24) * dotSize,
        alpha,
        brass,
      });
    const tailAlpha = (tail: number) => (tail ? 0.34 - tail * 0.1 : 0.95);

    // In through the keyhole, on to the database.
    const inbound = (time - passesAt - p.delay * 0.9) / 1.15;
    if (inbound > 0 && inbound < 1) {
      for (let tail = 0; tail < 3; tail++) {
        const at = inbound - tail * 0.016;
        if (at < 0) break;
        let x: number;
        let y: number;
        if (at < 0.5) {
          const leg = at * 2;
          x = entry.x + (gate.x - entry.x) * leg;
          y = entryY + (laneY - entryY) * ease(leg);
        } else {
          const leg = at * 2 - 1;
          x = gate.x + (databaseEdge - gate.x) * leg;
          y = laneY + databaseY * ease(leg);
        }
        const inKeyhole =
          Math.abs(x - gate.x - gate.thickness / 2) < 84 * scale;
        const alpha = tailAlpha(tail) * Math.min(1, inbound * 9);
        add(x, y, 1.7, tail, alpha, inKeyhole);
      }
    }

    // Back with the rows: held at the gate until the audit row is saved.
    let outbound = -1;
    const toGate = (time - returnsAt - p.delay * 0.7) / 0.7;
    if (toGate > 0 && toGate < 1) outbound = toGate * 0.5;
    const toAgent = (time - releasedAt - p.delay * 0.6) / 0.7;
    if (toAgent > 0 && toAgent < 1) outbound = 0.5 + toAgent * 0.5;
    if (outbound >= 0) {
      for (let tail = 0; tail < 3; tail++) {
        const at = outbound - tail * 0.012;
        if (at < 0) break;
        let x: number;
        let y: number;
        if (at < 0.5) {
          const leg = at * 2;
          x =
            databaseEdge + (gate.x + gate.thickness * 0.5 - databaseEdge) * leg;
          y = laneY + databaseY * (1 - ease(leg));
        } else {
          const leg = at * 2 - 1;
          x = gate.x + (entry.x - gate.x) * leg;
          y = laneY + (entryY - laneY) * ease(leg);
        }
        add(x, y, 1.8, tail, tailAlpha(tail), true);
      }
    }

    // Stopped: it hits the gate and falls off.
    const hit = (time - stoppedAt - p.delay * 0.8) / 0.75;
    if (hit <= 0) continue;
    const hitX = gate.x + (p.depth - 0.5) * 60 * scale;
    const hitY =
      gate.y + (p.lane - 0.5) * 120 * scale + (p.depth - 0.5) * 24 * scale;
    if (hit < 1) {
      for (let tail = 0; tail < 3; tail++) {
        const at = Math.max(0, hit - tail * 0.03);
        front.push({
          x: entry.x + (hitX - entry.x) * at,
          y: entryY + (hitY - entryY) * ease(at),
          radius: (1.7 + p.size * 1.7) * (1 - tail * 0.24) * dotSize,
          alpha: tail ? 0.3 : 0.95,
          brass: false,
        });
      }
    } else {
      const fall = (hit - 1) * 0.75;
      if (fall < 1.1) {
        front.push({
          x: hitX - (60 + p.size * 210) * scale * fall,
          y:
            hitY +
            ((p.spread - 0.62) * 170 * fall + 330 * fall * fall) * scale,
          radius: (1.4 + p.size) * dotSize,
          alpha: 0.9 * (1 - fall / 1.1),
          brass: false,
        });
      }
    }
  }
  return {behind, front};
}

function paintDatabase(
  ctx: CanvasRenderingContext2D,
  {geometry, database}: StageModel,
  palette: Palette,
  {time, busy}: Pick<Moment, 'time' | 'busy'>,
): void {
  // While it works, a light runs down the database's three disks.
  ctx.fillStyle = palette.ink;
  const scale = geometry.dotScale.database;
  const scan = ((time * 1.4) % 1) * 3;
  for (const d of database) {
    const lit = Math.max(0, busy * (1 - Math.abs(scan - d.disk - 0.4)));
    ctx.globalAlpha = Math.min(1, 0.16 + d.light * 0.74 + lit * 0.2);
    dot(ctx, d.x, d.y, (0.55 + d.light * 2.5 + lit * 0.7) * scale);
  }
}

function paintFace(
  ctx: CanvasRenderingContext2D,
  dots: FaceDot[],
  {scale, dotScale}: Geometry,
  palette: Palette,
  {glow, ripple}: Pick<Moment, 'glow' | 'ripple'>,
): void {
  const rippleRadius = ripple * 460 * scale;
  for (const d of dots) {
    let brass = d.rim;
    let alpha: number;
    let radius: number;
    if (d.rim) {
      alpha = 0.82 + 0.18 * glow;
      radius = (2.7 + glow * 1.1) * dotScale.face;
    } else {
      alpha = 0.2 + d.light * 0.74;
      radius = (0.6 + d.light * 3.15) * dotScale.face;
      const halo =
        glow *
        Math.max(
          0,
          1 -
            (d.fromCentre - GLOW_FULL * scale) /
              ((GLOW_REACH - GLOW_FULL) * scale),
        );
      if (halo > 0.02) {
        brass = halo > 0.28;
        radius += halo * 1.1 * dotScale.face;
        alpha = Math.min(1, alpha + halo * 0.3);
      }
      const crest = 1 - Math.abs(d.fromCentre - rippleRadius) / (46 * scale);
      if (isRippling(ripple) && crest > 0) {
        const push = crest * (1 - ripple / 1.3);
        radius += push * 2.6 * dotScale.face;
        alpha = Math.min(1, alpha + push);
        brass ||= push > 0.22;
      }
    }
    ctx.fillStyle = brass ? palette.brass : palette.ink;
    ctx.globalAlpha = alpha;
    dot(ctx, d.x, d.y, radius);
  }
}

const isRippling = (ripple: number) => ripple > 0 && ripple < 1.3;

function paintSparks(
  ctx: CanvasRenderingContext2D,
  sparks: Spark[],
  palette: Palette,
): void {
  for (const spark of sparks) {
    ctx.fillStyle = spark.brass ? palette.brass : palette.ink;
    ctx.globalAlpha = spark.alpha;
    dot(ctx, spark.x, spark.y, spark.radius);
  }
}

/** The gate is solid: a plate in the page's colour hides what is behind it. */
function paintPlate(
  ctx: CanvasRenderingContext2D,
  {geometry, edge}: StageModel,
  palette: Palette,
): void {
  const {gate, pitch, dotScale} = geometry;
  const halfDepth = gate.depth / 2 + pitch / 2;
  const halfHeight = gate.height / 2 + pitch / 2;
  const left = gate.x - halfDepth * SKEW_X;
  const right = gate.x + halfDepth * SKEW_X;
  const rise = halfDepth * SKEW_Y;
  ctx.globalAlpha = 1;
  ctx.fillStyle = palette.background;
  ctx.beginPath();
  ctx.moveTo(left, gate.y - halfHeight - rise);
  ctx.lineTo(left + gate.thickness, gate.y - halfHeight - rise);
  ctx.lineTo(right + gate.thickness, gate.y - halfHeight + rise);
  ctx.lineTo(right + gate.thickness, gate.y + halfHeight + rise);
  ctx.lineTo(right, gate.y + halfHeight + rise);
  ctx.lineTo(left, gate.y + halfHeight - rise);
  ctx.fill();

  ctx.fillStyle = palette.ink;
  for (const d of edge) {
    ctx.globalAlpha = 0.12 + d.light * 0.62;
    dot(ctx, d.x, d.y, (0.5 + d.light * 1.7) * dotScale.edge);
  }
}

/** Two thirds of the dots seldom move: painted once, then copied every frame. */
export type RestingLayers = {
  database: HTMLCanvasElement;
  plate: HTMLCanvasElement;
};

export function paintRestingLayers(
  ctx: CanvasRenderingContext2D,
  model: StageModel,
  palette: Palette,
): RestingLayers {
  const layer = (paint: (on: CanvasRenderingContext2D) => void) => {
    const canvas = document.createElement('canvas');
    canvas.width = ctx.canvas.width;
    canvas.height = ctx.canvas.height;
    const on = canvas.getContext('2d');
    if (on) {
      on.setTransform(ctx.getTransform());
      paint(on);
    }
    return canvas;
  };
  return {
    database: layer((on) =>
      paintDatabase(on, model, palette, {time: 0, busy: 0}),
    ),
    plate: layer((on) => {
      paintPlate(on, model, palette);
      paintFace(on, model.rest, model.geometry, palette, {glow: 0, ripple: 0});
    }),
  };
}

export function drawStage(
  ctx: CanvasRenderingContext2D,
  model: StageModel,
  layers: RestingLayers,
  palette: Palette,
  moment: Moment,
): void {
  const {geometry} = model;
  const {scale, dotScale} = geometry;
  const {open, busy, ripple} = moment;
  const sparks = sparksAt(model, moment);
  const copy = (layer: HTMLCanvasElement) => {
    ctx.save();
    ctx.resetTransform();
    ctx.globalAlpha = 1;
    ctx.drawImage(layer, 0, 0);
    ctx.restore();
  };

  ctx.clearRect(0, 0, geometry.width, geometry.height);
  if (busy > 0) paintDatabase(ctx, model, palette, moment);
  else copy(layers.database);
  paintSparks(ctx, sparks.behind, palette);

  if (isRippling(ripple)) {
    paintPlate(ctx, model, palette);
    paintFace(ctx, model.rest, geometry, palette, moment);
  } else {
    copy(layers.plate);
  }
  paintFace(ctx, model.face, geometry, palette, moment);

  // Small dots fill the keyhole while it is shut.
  ctx.fillStyle = palette.brass;
  const jolt = ripple > 0 && ripple < 0.8 ? 1 - ripple / 0.8 : 0;
  for (const d of model.hole) {
    const shut = 1 - ease(open * 1.5 - d.fromCentre / (190 * scale));
    const radius = (1.5 + jolt * 2) * shut * dotScale.face;
    if (radius <= 0.12) continue;
    ctx.globalAlpha = 0.42 + jolt * 0.55;
    dot(ctx, d.x, d.y, radius);
  }
  paintSparks(ctx, sparks.front, palette);
}
