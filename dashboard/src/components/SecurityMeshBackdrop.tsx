import React, { useEffect, useRef } from "react";
import { ThemeMode } from "../theme";

interface SecurityMeshBackdropProps {
  theme: ThemeMode;
}

function hashCell(col: number, row: number): number {
  let h = Math.imul(col * 374761393 + row * 668265263, 1274126177);
  h ^= h >>> 13;
  h = Math.imul(h, 1274126177);
  return ((h ^ (h >>> 16)) >>> 0) / 4294967295;
}

function drawPadlock(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  openProgress: number,
  alpha: number,
  strokeColor: string,
  accentColor: string
) {
  ctx.save();
  ctx.translate(x, y);
  ctx.lineCap = "round";
  ctx.lineJoin = "round";
  ctx.lineWidth = 1.1;

  // Lock body
  const bw = 11;
  const bh = 8.5;
  ctx.strokeStyle = strokeColor;
  ctx.globalAlpha = alpha;
  ctx.beginPath();
  ctx.roundRect(-bw / 2, -1.5, bw, bh, 2);
  ctx.stroke();

  // Keyhole dot
  ctx.fillStyle = openProgress > 0.35 ? accentColor : strokeColor;
  ctx.globalAlpha = alpha * 0.95;
  ctx.beginPath();
  ctx.arc(0, 2.6, 1.1, 0, Math.PI * 2);
  ctx.fill();

  // Shackle smoothly shifts open/locked as cursor approaches
  ctx.strokeStyle = openProgress > 0.35 ? accentColor : strokeColor;
  ctx.globalAlpha = alpha;
  const lift = openProgress * 2.4;
  ctx.beginPath();
  ctx.moveTo(-3.2, -1.5);
  ctx.lineTo(-3.2, -4.5 - lift);
  ctx.arc(0, -4.5 - lift, 3.2, Math.PI, 0, false);
  ctx.lineTo(3.2, -1.5 - lift * 0.95);
  ctx.stroke();

  ctx.restore();
}

function drawShield(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  influence: number,
  alpha: number,
  strokeColor: string,
  accentColor: string
) {
  ctx.save();
  ctx.translate(x, y);
  ctx.lineCap = "round";
  ctx.lineJoin = "round";
  ctx.lineWidth = 1.1;
  ctx.strokeStyle = strokeColor;
  ctx.globalAlpha = alpha;

  ctx.beginPath();
  ctx.moveTo(0, -7);
  ctx.lineTo(5.6, -4.5);
  ctx.lineTo(5.6, 0.5);
  ctx.quadraticCurveTo(5.6, 5.2, 0, 7.4);
  ctx.quadraticCurveTo(-5.6, 5.2, -5.6, 0.5);
  ctx.lineTo(-5.6, -4.5);
  ctx.closePath();
  ctx.stroke();

  if (influence > 0.2) {
    ctx.strokeStyle = accentColor;
    ctx.globalAlpha = alpha * Math.min(1, (influence - 0.15) * 1.4);
    ctx.beginPath();
    ctx.moveTo(-2.3, 0.3);
    ctx.lineTo(-0.5, 2.1);
    ctx.lineTo(2.7, -1.5);
    ctx.stroke();
  }

  ctx.restore();
}

function drawKeyNode(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  influence: number,
  alpha: number,
  strokeColor: string,
  accentColor: string
) {
  ctx.save();
  ctx.translate(x, y);
  ctx.lineCap = "round";
  ctx.lineJoin = "round";
  ctx.lineWidth = 1.1;
  ctx.strokeStyle = influence > 0.3 ? accentColor : strokeColor;
  ctx.globalAlpha = alpha;

  // Bow (ring)
  ctx.beginPath();
  ctx.arc(-3.5, 0, 2.7, 0, Math.PI * 2);
  ctx.stroke();

  // Stem & teeth
  ctx.beginPath();
  ctx.moveTo(-0.8, 0);
  ctx.lineTo(6.2, 0);
  ctx.moveTo(3.4, 0);
  ctx.lineTo(3.4, 2.4);
  ctx.moveTo(5.6, 0);
  ctx.lineTo(5.6, 1.9);
  ctx.stroke();

  ctx.restore();
}

function drawSecurityNode(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  influence: number,
  alpha: number,
  strokeColor: string,
  accentColor: string
) {
  ctx.save();
  ctx.translate(x, y);
  ctx.lineCap = "round";
  ctx.lineJoin = "round";
  ctx.lineWidth = 1;
  ctx.strokeStyle = influence > 0.28 ? accentColor : strokeColor;
  ctx.globalAlpha = alpha;

  // Outer hexagonal security node
  const r = 4.6;
  ctx.beginPath();
  for (let i = 0; i < 6; i++) {
    const angle = (Math.PI / 3) * i - Math.PI / 6;
    const px = Math.cos(angle) * r;
    const py = Math.sin(angle) * r;
    if (i === 0) ctx.moveTo(px, py);
    else ctx.lineTo(px, py);
  }
  ctx.closePath();
  ctx.stroke();

  // Inner core dot
  ctx.fillStyle = influence > 0.25 ? accentColor : strokeColor;
  ctx.globalAlpha = alpha * (0.75 + influence * 0.4);
  ctx.beginPath();
  ctx.arc(0, 0, 1.35 + influence * 0.45, 0, Math.PI * 2);
  ctx.fill();

  ctx.restore();
}

export const SecurityMeshBackdrop: React.FC<SecurityMeshBackdropProps> = ({ theme }) => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const themeRef = useRef<ThemeMode>(theme);
  themeRef.current = theme;

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const prefersReducedMotion =
      typeof window !== "undefined" &&
      window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;

    let width = window.innerWidth;
    let height = window.innerHeight;
    let dpr = Math.min(window.devicePixelRatio || 1, 2);

    const resize = () => {
      width = window.innerWidth;
      height = window.innerHeight;
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };

    resize();

    // Cursor spotlight state (smoothed via lerp, zero React re-renders)
    const pointer = {
      targetX: width * 0.5,
      targetY: height * 0.38,
      x: width * 0.5,
      y: height * 0.38,
      active: false,
      strength: 0,
    };

    const onMouseMove = (e: MouseEvent) => {
      pointer.targetX = e.clientX;
      pointer.targetY = e.clientY;
      pointer.active = true;
    };

    const onMouseLeave = () => {
      pointer.active = false;
    };

    window.addEventListener("resize", resize);
    window.addEventListener("mousemove", onMouseMove, { passive: true });
    document.addEventListener("mouseleave", onMouseLeave);

    const CELL = 56;
    const SPOTLIGHT_RADIUS = 285;
    let rafId = 0;

    const renderFrame = (timeMs: number) => {
      const isDark = themeRef.current === "dark";
      const t = timeMs * 0.001;

      // Smoothly interpolate spotlight coordinates & intensity
      if (!prefersReducedMotion) {
        if (!pointer.active) {
          // Gentle ambient breathing focal point before cursor interacts
          pointer.targetX = width * 0.5 + Math.cos(t * 0.25) * 90;
          pointer.targetY = height * 0.36 + Math.sin(t * 0.2) * 45;
        }
        pointer.x += (pointer.targetX - pointer.x) * 0.11;
        pointer.y += (pointer.targetY - pointer.y) * 0.11;
        const targetStrength = pointer.active ? 1 : 0.32;
        pointer.strength += (targetStrength - pointer.strength) * 0.06;
      } else {
        pointer.strength = 0.25;
      }

      ctx.clearRect(0, 0, width, height);

      // Soft ambient top glow + cursor radial spotlight
      const topGlow = ctx.createRadialGradient(
        width * 0.5,
        -60,
        20,
        width * 0.5,
        height * 0.22,
        Math.max(width * 0.55, 520)
      );
      if (isDark) {
        topGlow.addColorStop(0, "rgba(34, 211, 238, 0.08)");
        topGlow.addColorStop(0.55, "rgba(20, 184, 166, 0.03)");
        topGlow.addColorStop(1, "rgba(11, 15, 25, 0)");
      } else {
        topGlow.addColorStop(0, "rgba(8, 145, 178, 0.07)");
        topGlow.addColorStop(0.55, "rgba(13, 148, 136, 0.025)");
        topGlow.addColorStop(1, "rgba(248, 250, 252, 0)");
      }
      ctx.fillStyle = topGlow;
      ctx.fillRect(0, 0, width, height);

      if (pointer.strength > 0.01) {
        const cursorGlow = ctx.createRadialGradient(
          pointer.x,
          pointer.y,
          0,
          pointer.x,
          pointer.y,
          SPOTLIGHT_RADIUS * 1.15
        );
        const peak = (isDark ? 0.095 : 0.08) * pointer.strength;
        cursorGlow.addColorStop(0, `rgba(34, 211, 238, ${peak.toFixed(4)})`);
        cursorGlow.addColorStop(0.45, `rgba(20, 184, 166, ${(peak * 0.45).toFixed(4)})`);
        cursorGlow.addColorStop(1, "rgba(34, 211, 238, 0)");
        ctx.fillStyle = cursorGlow;
        ctx.fillRect(0, 0, width, height);
      }

      const cols = Math.ceil(width / CELL) + 1;
      const rows = Math.ceil(height / CELL) + 1;

      // 1. Subtle Base Architectural Grid
      ctx.save();
      ctx.lineWidth = 1;
      ctx.strokeStyle = isDark ? "rgba(148, 163, 184, 0.045)" : "rgba(100, 116, 139, 0.065)";
      ctx.beginPath();
      for (let c = 0; c <= cols; c++) {
        const gx = c * CELL + 0.5;
        ctx.moveTo(gx, 0);
        ctx.lineTo(gx, height);
      }
      for (let r = 0; r <= rows; r++) {
        const gy = r * CELL + 0.5;
        ctx.moveTo(0, gy);
        ctx.lineTo(width, gy);
      }
      ctx.stroke();
      ctx.restore();

      // 2. Cursor-Illuminated Grid Intersections & Mesh Segments
      const minCol = Math.max(0, Math.floor((pointer.x - SPOTLIGHT_RADIUS) / CELL));
      const maxCol = Math.min(cols, Math.ceil((pointer.x + SPOTLIGHT_RADIUS) / CELL));
      const minRow = Math.max(0, Math.floor((pointer.y - SPOTLIGHT_RADIUS) / CELL));
      const maxRow = Math.min(rows, Math.ceil((pointer.y + SPOTLIGHT_RADIUS) / CELL));

      const baseCyan = isDark ? "34, 211, 238" : "8, 145, 178";
      const baseTeal = isDark ? "45, 212, 191" : "13, 148, 136";

      for (let c = minCol; c <= maxCol; c++) {
        for (let r = minRow; r <= maxRow; r++) {
          const ix = c * CELL;
          const iy = r * CELL;
          const dist = Math.hypot(ix - pointer.x, iy - pointer.y);
          if (dist > SPOTLIGHT_RADIUS) continue;

          const falloff = Math.pow(1 - dist / SPOTLIGHT_RADIUS, 1.85) * pointer.strength;
          if (falloff < 0.02) continue;

          // Illuminated local grid segments extending from intersection
          const segAlpha = falloff * (isDark ? 0.22 : 0.2);
          ctx.strokeStyle = `rgba(${baseCyan}, ${segAlpha.toFixed(3)})`;
          ctx.lineWidth = 1;
          ctx.beginPath();
          ctx.moveTo(ix - 9, iy + 0.5);
          ctx.lineTo(ix + 9, iy + 0.5);
          ctx.moveTo(ix + 0.5, iy - 9);
          ctx.lineTo(ix + 0.5, iy + 9);
          ctx.stroke();

          // Glowing intersection node
          const nodeRadius = 1.15 + falloff * 1.45;
          ctx.fillStyle = `rgba(${baseTeal}, ${(falloff * (isDark ? 0.58 : 0.5)).toFixed(3)})`;
          ctx.beginPath();
          ctx.arc(ix + 0.5, iy + 0.5, nodeRadius, 0, Math.PI * 2);
          ctx.fill();
        }
      }

      // 3. Subtle Security Iconography Distributed Across Grid Blocks (Reactive to Cursor)
      const strokeBase = isDark ? "#64748b" : "#64748b";
      const accentCyan = isDark ? "#22d3ee" : "#0891b2";
      const accentEmerald = isDark ? "#34d399" : "#059669";

      for (let c = 0; c < cols; c++) {
        for (let r = 0; r < rows; r++) {
          const cx = c * CELL + CELL * 0.5;
          const cy = r * CELL + CELL * 0.5;

          const dist = Math.hypot(cx - pointer.x, cy - pointer.y);
          const rawInfluence = Math.max(0, 1 - dist / SPOTLIGHT_RADIUS);
          const influence = Math.pow(rawInfluence, 1.55) * pointer.strength;

          // Subtle resting visibility across all grid blocks; gently illuminates near cursor
          const restAlpha = isDark ? 0.068 : 0.08;
          const peakBoost = isDark ? 0.34 : 0.3;
          const alpha = restAlpha + influence * peakBoost;

          if (alpha < 0.015) continue;

          // Deterministic balanced distribution of padlocks, shields, keys, and nodes across blocks
          const kind = (c * 3 + r * 5 + Math.floor(hashCell(c + 11, r + 23) * 4)) % 4;
          const strokeCol = influence > 0.26 ? accentCyan : strokeBase;

          ctx.save();
          ctx.translate(cx, cy);
          ctx.scale(0.88, 0.88);
          ctx.translate(-cx, -cy);

          if (kind === 0) {
            // Padlock shifts subtly between locked & open as cursor glides over it
            const pulse = prefersReducedMotion ? 0 : Math.sin(t * 2.2 + c + r) * 0.12;
            const openProgress = Math.max(
              0,
              Math.min(1, influence * 1.15 + (influence > 0.2 ? pulse : 0))
            );
            drawPadlock(ctx, cx, cy, openProgress, alpha, strokeCol, accentEmerald);
          } else if (kind === 1) {
            drawShield(ctx, cx, cy, influence, alpha, strokeCol, accentCyan);
          } else if (kind === 2) {
            drawKeyNode(ctx, cx, cy, influence, alpha, strokeCol, accentCyan);
          } else {
            drawSecurityNode(ctx, cx, cy, influence, alpha, strokeCol, accentCyan);
          }

          ctx.restore();
        }
      }

      if (!prefersReducedMotion) {
        rafId = window.requestAnimationFrame(renderFrame);
      }
    };

    rafId = window.requestAnimationFrame(renderFrame);

    return () => {
      window.cancelAnimationFrame(rafId);
      window.removeEventListener("resize", resize);
      window.removeEventListener("mousemove", onMouseMove);
      document.removeEventListener("mouseleave", onMouseLeave);
    };
  }, []);

  return (
    <canvas
      ref={canvasRef}
      aria-hidden="true"
      className="pointer-events-none fixed inset-0 z-0"
    />
  );
};
