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
  const baseCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const revealCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const themeRef = useRef<ThemeMode>(theme);
  themeRef.current = theme;

  useEffect(() => {
    const baseCanvas = baseCanvasRef.current;
    const revealCanvas = revealCanvasRef.current;
    if (!baseCanvas || !revealCanvas) return;
    const baseCtx = baseCanvas.getContext("2d");
    const ctx = revealCanvas.getContext("2d");
    if (!baseCtx || !ctx) return;

    const prefersReducedMotion =
      typeof window !== "undefined" &&
      window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;

    const CELL = 56;
    const SPOTLIGHT_RADIUS = 235;

    let width = window.innerWidth;
    let height = window.innerHeight;
    let dpr = Math.min(window.devicePixelRatio || 1, 2);

    const drawStaticBase = () => {
      const isDark = themeRef.current === "dark";
      baseCtx.clearRect(0, 0, width, height);

      // Subtle, dark moody ambient vignette at top
      const topGlow = baseCtx.createRadialGradient(
        width * 0.5,
        -80,
        20,
        width * 0.5,
        height * 0.2,
        Math.max(width * 0.5, 480)
      );
      if (isDark) {
        topGlow.addColorStop(0, "rgba(34, 211, 238, 0.032)");
        topGlow.addColorStop(0.55, "rgba(20, 184, 166, 0.012)");
        topGlow.addColorStop(1, "rgba(11, 15, 25, 0)");
      } else {
        topGlow.addColorStop(0, "rgba(8, 145, 178, 0.045)");
        topGlow.addColorStop(0.55, "rgba(13, 148, 136, 0.015)");
        topGlow.addColorStop(1, "rgba(248, 250, 252, 0)");
      }
      baseCtx.fillStyle = topGlow;
      baseCtx.fillRect(0, 0, width, height);

      // Faint, softly blurred idle architectural grid
      const cols = Math.ceil(width / CELL) + 1;
      const rows = Math.ceil(height / CELL) + 1;

      baseCtx.save();
      baseCtx.lineWidth = 1;
      baseCtx.strokeStyle = isDark ? "rgba(148, 163, 184, 0.032)" : "rgba(100, 116, 139, 0.055)";
      baseCtx.beginPath();
      for (let c = 0; c <= cols; c++) {
        const gx = c * CELL + 0.5;
        baseCtx.moveTo(gx, 0);
        baseCtx.lineTo(gx, height);
      }
      for (let r = 0; r <= rows; r++) {
        const gy = r * CELL + 0.5;
        baseCtx.moveTo(0, gy);
        baseCtx.lineTo(width, gy);
      }
      baseCtx.stroke();
      baseCtx.restore();
    };

    const resize = () => {
      width = window.innerWidth;
      height = window.innerHeight;
      dpr = Math.min(window.devicePixelRatio || 1, 2);

      for (const [el, context] of [
        [baseCanvas, baseCtx],
        [revealCanvas, ctx],
      ] as const) {
        el.width = Math.floor(width * dpr);
        el.height = Math.floor(height * dpr);
        el.style.width = `${width}px`;
        el.style.height = `${height}px`;
        context.setTransform(dpr, 0, 0, dpr, 0, 0);
      }
      drawStaticBase();
    };

    resize();

    // Hover-only cursor spotlight state (starts hidden at rest, pauses RAF when settled)
    const pointer = {
      targetX: -999,
      targetY: -999,
      x: -999,
      y: -999,
      active: false,
      hasMoved: false,
      strength: 0,
    };

    let rafId = 0;
    let isLooping = false;

    const startLoop = () => {
      if (!isLooping) {
        isLooping = true;
        rafId = window.requestAnimationFrame(renderFrame);
      }
    };

    const onMouseMove = (e: MouseEvent) => {
      pointer.targetX = e.clientX;
      pointer.targetY = e.clientY;
      if (!pointer.hasMoved) {
        pointer.x = e.clientX;
        pointer.y = e.clientY;
        pointer.hasMoved = true;
      }
      pointer.active = true;
      startLoop();
    };

    const onMouseLeave = () => {
      pointer.active = false;
      startLoop();
    };

    window.addEventListener("resize", resize);
    window.addEventListener("mousemove", onMouseMove, { passive: true });
    document.addEventListener("mouseleave", onMouseLeave);
    window.addEventListener("blur", onMouseLeave);

    const renderFrame = (timeMs: number) => {
      const isDark = themeRef.current === "dark";
      const t = timeMs * 0.001;

      if (!prefersReducedMotion) {
        pointer.x += (pointer.targetX - pointer.x) * 0.14;
        pointer.y += (pointer.targetY - pointer.y) * 0.14;
        const targetStrength = pointer.active ? 1 : 0;
        pointer.strength += (targetStrength - pointer.strength) * 0.08;
      } else {
        pointer.x = pointer.targetX;
        pointer.y = pointer.targetY;
        pointer.strength = pointer.active ? 0.85 : 0;
      }

      ctx.clearRect(0, 0, width, height);

      // Keep locks & glyphs hidden at rest; only draw crisp hover layer when cursor is active
      if (pointer.strength > 0.01 && pointer.hasMoved) {
        const cols = Math.ceil(width / CELL) + 1;
        const rows = Math.ceil(height / CELL) + 1;

        // Moody, understated cursor glow
        const cursorGlow = ctx.createRadialGradient(
          pointer.x,
          pointer.y,
          0,
          pointer.x,
          pointer.y,
          SPOTLIGHT_RADIUS * 1.05
        );
        const peakGlow = (isDark ? 0.055 : 0.065) * pointer.strength;
        cursorGlow.addColorStop(0, `rgba(34, 211, 238, ${peakGlow.toFixed(4)})`);
        cursorGlow.addColorStop(0.5, `rgba(20, 184, 166, ${(peakGlow * 0.35).toFixed(4)})`);
        cursorGlow.addColorStop(1, "rgba(34, 211, 238, 0)");
        ctx.fillStyle = cursorGlow;
        ctx.fillRect(
          pointer.x - SPOTLIGHT_RADIUS * 1.1,
          pointer.y - SPOTLIGHT_RADIUS * 1.1,
          SPOTLIGHT_RADIUS * 2.2,
          SPOTLIGHT_RADIUS * 2.2
        );

        const minCol = Math.max(0, Math.floor((pointer.x - SPOTLIGHT_RADIUS) / CELL));
        const maxCol = Math.min(cols, Math.ceil((pointer.x + SPOTLIGHT_RADIUS) / CELL));
        const minRow = Math.max(0, Math.floor((pointer.y - SPOTLIGHT_RADIUS) / CELL));
        const maxRow = Math.min(rows, Math.ceil((pointer.y + SPOTLIGHT_RADIUS) / CELL));

        const baseCyan = isDark ? "34, 211, 238" : "8, 145, 178";
        const baseTeal = isDark ? "45, 212, 191" : "13, 148, 136";

        // 1. Sharp Cursor-Proximity Grid Intersections & Subtle Block Borders
        for (let c = minCol; c <= maxCol; c++) {
          for (let r = minRow; r <= maxRow; r++) {
            const ix = c * CELL;
            const iy = r * CELL;
            const dist = Math.hypot(ix - pointer.x, iy - pointer.y);
            if (dist > SPOTLIGHT_RADIUS) continue;

            const falloff = Math.pow(1 - dist / SPOTLIGHT_RADIUS, 2.0) * pointer.strength;
            if (falloff < 0.02) continue;

            const segAlpha = falloff * (isDark ? 0.16 : 0.18);
            ctx.strokeStyle = `rgba(${baseCyan}, ${segAlpha.toFixed(3)})`;
            ctx.lineWidth = 1;
            ctx.beginPath();
            ctx.moveTo(ix - 10, iy + 0.5);
            ctx.lineTo(ix + 10, iy + 0.5);
            ctx.moveTo(ix + 0.5, iy - 10);
            ctx.lineTo(ix + 0.5, iy + 10);
            ctx.stroke();

            const nodeRadius = 1.0 + falloff * 1.15;
            ctx.fillStyle = `rgba(${baseTeal}, ${(falloff * (isDark ? 0.42 : 0.4)).toFixed(3)})`;
            ctx.beginPath();
            ctx.arc(ix + 0.5, iy + 0.5, nodeRadius, 0, Math.PI * 2);
            ctx.fill();
          }
        }

        // 2. Hover-Only Locks & Security Glyphs Inside Nearby Grid Blocks
        const strokeBase = isDark ? "#64748b" : "#475569";
        const accentCyan = isDark ? "#22d3ee" : "#0891b2";
        const accentEmerald = isDark ? "#34d399" : "#059669";

        for (let c = Math.max(0, minCol - 1); c < Math.min(cols, maxCol + 1); c++) {
          for (let r = Math.max(0, minRow - 1); r < Math.min(rows, maxRow + 1); r++) {
            const cx = c * CELL + CELL * 0.5;
            const cy = r * CELL + CELL * 0.5;

            const dist = Math.hypot(cx - pointer.x, cy - pointer.y);
            if (dist >= SPOTLIGHT_RADIUS) continue;

            const rawInfluence = 1 - dist / SPOTLIGHT_RADIUS;
            const influence = Math.pow(rawInfluence, 1.85) * pointer.strength;
            const alpha = influence * (isDark ? 0.36 : 0.34);

            if (alpha < 0.012) continue;

            const kind = (c * 3 + r * 5 + Math.floor(hashCell(c + 11, r + 23) * 4)) % 4;
            const strokeCol = influence > 0.25 ? accentCyan : strokeBase;

            ctx.save();
            ctx.translate(cx, cy);
            ctx.scale(0.86, 0.86);
            ctx.translate(-cx, -cy);

            if (kind === 0) {
              const pulse = prefersReducedMotion ? 0 : Math.sin(t * 2.2 + c + r) * 0.1;
              const openProgress = Math.max(
                0,
                Math.min(1, influence * 1.2 + (influence > 0.2 ? pulse : 0))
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
      }

      // Pause RAF loop when spotlight has settled to 0% at idle (0% idle CPU/GPU)
      if (!pointer.active && pointer.strength <= 0.005) {
        pointer.strength = 0;
        isLooping = false;
        return;
      }

      if (prefersReducedMotion) {
        isLooping = false;
        return;
      }

      rafId = window.requestAnimationFrame(renderFrame);
    };

    return () => {
      window.cancelAnimationFrame(rafId);
      isLooping = false;
      window.removeEventListener("resize", resize);
      window.removeEventListener("mousemove", onMouseMove);
      document.removeEventListener("mouseleave", onMouseLeave);
      window.removeEventListener("blur", onMouseLeave);
    };
  }, [theme]);

  return (
    <div aria-hidden="true" className="pointer-events-none fixed inset-0 z-0">
      {/* Softly blurred, dark moody idle grid layer */}
      <canvas ref={baseCanvasRef} className="fixed inset-0 blur-[1.5px] opacity-90" />
      {/* Sharp hover-only reveal layer for locks, shields, keys, nodes & crosshairs */}
      <canvas ref={revealCanvasRef} className="fixed inset-0" />
    </div>
  );
};
