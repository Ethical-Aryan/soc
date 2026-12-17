import { useEffect, useRef } from 'react';

interface GeoPoint {
  lat: number;
  lon: number;
}

const THREAT_NODES: Array<GeoPoint & { tone: 'teal' | 'cyan' | 'amber' }> = [
  { lat: 37.7, lon: -122.4, tone: 'cyan' }, // US West
  { lat: 40.7, lon: -74.0, tone: 'teal' }, // US East
  { lat: 51.5, lon: -0.1, tone: 'teal' }, // London
  { lat: 50.1, lon: 8.7, tone: 'cyan' }, // Frankfurt
  { lat: 28.6, lon: 77.2, tone: 'teal' }, // India
  { lat: 1.3, lon: 103.8, tone: 'cyan' }, // Singapore
  { lat: 35.7, lon: 139.7, tone: 'teal' }, // Tokyo
  { lat: -23.5, lon: -46.6, tone: 'amber' }, // Sao Paulo
  { lat: -33.9, lon: 151.2, tone: 'teal' }, // Sydney
  { lat: 55.8, lon: 37.6, tone: 'amber' }, // Eastern Europe
];

const ARCS: Array<[number, number]> = [
  [0, 1],
  [1, 2],
  [2, 3],
  [3, 4],
  [4, 5],
  [5, 6],
  [1, 7],
  [9, 3],
  [5, 8],
  [0, 6],
];

function toCartesian(latDeg: number, lonDeg: number, radius: number, rotY: number) {
  const lat = (latDeg * Math.PI) / 180;
  const lon = (lonDeg * Math.PI) / 180 + rotY;
  const cosLat = Math.cos(lat);
  const x = radius * cosLat * Math.sin(lon);
  const y = -radius * Math.sin(lat);
  const z = radius * cosLat * Math.cos(lon);
  return { x, y, z };
}

/** Simple procedural land-mass density mask so the dot matrix evokes continents. */
function isPseudoLand(lat: number, lon: number): boolean {
  const blobs: Array<[number, number, number, number]> = [
    [48, -102, 22, 34], // North America
    [22, -100, 11, 14], // Central
    [-16, -58, 25, 18], // South America
    [52, 18, 16, 28], // Europe
    [12, 20, 26, 24], // Africa
    [48, 86, 24, 52], // Asia
    [21, 79, 14, 15], // India
    [-25, 134, 12, 20], // Australia
    [35, 136, 9, 10], // East Asia rim
  ];
  for (const [bLat, bLon, rLat, rLon] of blobs) {
    const dLat = (lat - bLat) / rLat;
    const dLon = (lon - bLon) / rLon;
    const wave = 0.22 * Math.sin(lat * 0.24 + lon * 0.14) + 0.14 * Math.cos(lon * 0.31);
    if (dLat * dLat + dLon * dLon < 1.0 + wave) return true;
  }
  return false;
}

export function CyberGlobeCanvas({ className }: { className?: string }) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const prefersReduced =
      typeof window !== 'undefined' &&
      window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

    // Precompute Fibonacci-like grid points for globe dots
    const dots: Array<{ lat: number; lon: number; land: boolean }> = [];
    for (let lat = -76; lat <= 76; lat += 6) {
      const step = Math.max(6, Math.round(6 / Math.max(0.28, Math.cos((lat * Math.PI) / 180))));
      for (let lon = -180; lon < 180; lon += step) {
        dots.push({ lat, lon, land: isPseudoLand(lat, lon) });
      }
    }

    let rafId = 0;
    let rotY = -0.55;
    let t = 0;

    const draw = () => {
      const rect = canvas.getBoundingClientRect();
      const width = Math.max(240, rect.width);
      const height = Math.max(240, rect.height);
      const dpr = Math.min(window.devicePixelRatio || 1, 2);

      if (canvas.width !== Math.round(width * dpr) || canvas.height !== Math.round(height * dpr)) {
        canvas.width = Math.round(width * dpr);
        canvas.height = Math.round(height * dpr);
      }
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, width, height);

      const cx = width * 0.5;
      const cy = height * 0.51;
      const radius = Math.min(width, height) * 0.37;

      // Ambient atmospheric glow halo
      const halo = ctx.createRadialGradient(cx, cy, radius * 0.35, cx, cy, radius * 1.48);
      halo.addColorStop(0, 'rgba(45, 212, 191, 0.20)');
      halo.addColorStop(0.55, 'rgba(13, 148, 136, 0.11)');
      halo.addColorStop(1, 'rgba(3, 8, 8, 0)');
      ctx.fillStyle = halo;
      ctx.beginPath();
      ctx.arc(cx, cy, radius * 1.48, 0, Math.PI * 2);
      ctx.fill();

      // Core dark sphere shading
      const sphereGrad = ctx.createRadialGradient(
        cx - radius * 0.3,
        cy - radius * 0.3,
        radius * 0.1,
        cx,
        cy,
        radius,
      );
      sphereGrad.addColorStop(0, 'rgba(20, 83, 80, 0.45)');
      sphereGrad.addColorStop(0.6, 'rgba(6, 26, 26, 0.72)');
      sphereGrad.addColorStop(1, 'rgba(3, 11, 11, 0.94)');
      ctx.fillStyle = sphereGrad;
      ctx.beginPath();
      ctx.arc(cx, cy, radius, 0, Math.PI * 2);
      ctx.fill();

      // Rim glow outline
      ctx.strokeStyle = 'rgba(94, 234, 212, 0.32)';
      ctx.lineWidth = 1.25;
      ctx.beginPath();
      ctx.arc(cx, cy, radius, 0, Math.PI * 2);
      ctx.stroke();

      // Tilted orbital wireframe rings
      ctx.save();
      ctx.translate(cx, cy);
      for (const tilt of [-0.42, 0.34]) {
        ctx.save();
        ctx.rotate(tilt);
        ctx.strokeStyle = 'rgba(94, 234, 212, 0.13)';
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.ellipse(0, 0, radius * 1.24, radius * 0.34, 0, 0, Math.PI * 2);
        ctx.stroke();
        ctx.restore();
      }
      ctx.restore();

      // Dot matrix globe surface
      for (const dot of dots) {
        const p = toCartesian(dot.lat, dot.lon, radius, rotY);
        if (p.z < -radius * 0.15) continue;
        const depth = (p.z + radius) / (2 * radius);
        const alpha = dot.land ? 0.18 + depth * 0.68 : 0.04 + depth * 0.14;
        const size = dot.land ? 0.8 + depth * 1.15 : 0.6 + depth * 0.4;
        ctx.fillStyle = dot.land
          ? `rgba(94, 234, 212, ${alpha.toFixed(3)})`
          : `rgba(45, 212, 191, ${alpha.toFixed(3)})`;
        ctx.beginPath();
        ctx.arc(cx + p.x, cy + p.y, size, 0, Math.PI * 2);
        ctx.fill();
      }

      // Geodesic arcs connecting threat nodes
      for (let i = 0; i < ARCS.length; i++) {
        const [aIdx, bIdx] = ARCS[i];
        const a = THREAT_NODES[aIdx];
        const b = THREAT_NODES[bIdx];
        const pa = toCartesian(a.lat, a.lon, radius, rotY);
        const pb = toCartesian(b.lat, b.lon, radius, rotY);
        if (pa.z < -radius * 0.25 && pb.z < -radius * 0.25) continue;

        const mx = (pa.x + pb.x) * 0.5;
        const my = (pa.y + pb.y) * 0.5;
        const mz = (pa.z + pb.z) * 0.5;
        const mLen = Math.hypot(mx, my, mz) || 1;
        const lift = radius * 1.28;
        const cpx = cx + (mx / mLen) * lift;
        const cpy = cy + (my / mLen) * lift;

        const x0 = cx + pa.x;
        const y0 = cy + pa.y;
        const x1 = cx + pb.x;
        const y1 = cy + pb.y;

        ctx.strokeStyle =
          i % 4 === 0 ? 'rgba(251, 191, 36, 0.34)' : 'rgba(94, 234, 212, 0.38)';
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(x0, y0);
        ctx.quadraticCurveTo(cpx, cpy, x1, y1);
        ctx.stroke();

        // Moving signal pulse along arc
        const u = (t * 0.32 + i * 0.17) % 1;
        const inv = 1 - u;
        const px = inv * inv * x0 + 2 * inv * u * cpx + u * u * x1;
        const py = inv * inv * y0 + 2 * inv * u * cpy + u * u * y1;
        ctx.fillStyle = i % 4 === 0 ? 'rgba(253, 224, 71, 0.92)' : 'rgba(153, 246, 228, 0.95)';
        ctx.beginPath();
        ctx.arc(px, py, 1.9, 0, Math.PI * 2);
        ctx.fill();
      }

      // Threat node beacons
      for (const node of THREAT_NODES) {
        const p = toCartesian(node.lat, node.lon, radius, rotY);
        if (p.z < 0) continue;
        const color =
          node.tone === 'amber'
            ? 'rgba(251, 191, 36,'
            : node.tone === 'cyan'
              ? 'rgba(103, 232, 249,'
              : 'rgba(94, 234, 212,';
        const nx = cx + p.x;
        const ny = cy + p.y;
        const pulse = 3.5 + ((Math.sin(t * 2.2 + node.lon) + 1) * 0.5) * 3.5;

        ctx.strokeStyle = `${color}0.45)`;
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.arc(nx, ny, pulse, 0, Math.PI * 2);
        ctx.stroke();

        ctx.fillStyle = `${color}0.95)`;
        ctx.beginPath();
        ctx.arc(nx, ny, 2.2, 0, Math.PI * 2);
        ctx.fill();
      }

      if (!prefersReduced) {
        rotY += 0.0022;
        t += 0.016;
        rafId = window.requestAnimationFrame(draw);
      }
    };

    draw();
    return () => {
      if (rafId) window.cancelAnimationFrame(rafId);
    };
  }, []);

  return (
    <canvas
      ref={canvasRef}
      aria-label="Animated global threat correlation topology visualization"
      className={className}
    />
  );
}
