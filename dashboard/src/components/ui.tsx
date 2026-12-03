import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  HelpCircle,
  Info,
  X,
  XCircle,
} from "lucide-react";

export type ToastVariant = "success" | "error" | "warning" | "info";

export interface ToastItem {
  id: string;
  title: string;
  description?: string;
  variant: ToastVariant;
}

export function formatTime(iso?: string | null): string {
  const target = iso ? new Date(iso) : new Date();
  if (Number.isNaN(target.getTime())) return iso ?? "—";
  return target.toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function useToasts() {
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const timersRef = useRef<Map<string, number>>(new Map());

  const dismiss = useCallback((id: string) => {
    const timer = timersRef.current.get(id);
    if (timer !== undefined) {
      window.clearTimeout(timer);
      timersRef.current.delete(id);
    }
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const push = useCallback(
    (title: string, variant: ToastVariant = "info", description?: string) => {
      const id = `toast_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
      setToasts((prev) => [...prev.slice(-3), { id, title, description, variant }]);
      const timer = window.setTimeout(() => {
        timersRef.current.delete(id);
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, 4200);
      timersRef.current.set(id, timer);
    },
    []
  );

  useEffect(() => {
    const map = timersRef.current;
    return () => {
      for (const timer of map.values()) {
        window.clearTimeout(timer);
      }
      map.clear();
    };
  }, []);

  return { toasts, push, dismiss };
}

export const ToastStack: React.FC<{
  toasts: ToastItem[];
  onDismiss: (id: string) => void;
}> = React.memo(({ toasts, onDismiss }) => {
  if (toasts.length === 0) return null;

  return (
    <div
      aria-live="polite"
      className="fixed bottom-5 right-5 z-50 flex flex-col gap-2.5 w-full max-w-sm pointer-events-none"
    >
      {toasts.map((t) => {
        const styles =
          t.variant === "success"
            ? "border-emerald-300 dark:border-emerald-500/35 bg-white/95 dark:bg-[#0D1322]/95 backdrop-blur-xl"
            : t.variant === "error"
              ? "border-red-300 dark:border-red-500/35 bg-white/95 dark:bg-[#0D1322]/95 backdrop-blur-xl"
              : t.variant === "warning"
                ? "border-amber-300 dark:border-amber-500/35 bg-white/95 dark:bg-[#0D1322]/95 backdrop-blur-xl"
                : "border-cyan-300 dark:border-cyan-500/35 bg-white/95 dark:bg-[#0D1322]/95 backdrop-blur-xl";

        const Icon =
          t.variant === "success"
            ? CheckCircle2
            : t.variant === "error"
              ? XCircle
              : t.variant === "warning"
                ? AlertTriangle
                : Info;

        const iconColor =
          t.variant === "success"
            ? "text-emerald-600 dark:text-emerald-400"
            : t.variant === "error"
              ? "text-red-600 dark:text-red-400"
              : t.variant === "warning"
                ? "text-amber-600 dark:text-amber-400"
                : "text-cyan-600 dark:text-cyan-400";

        return (
          <div
            key={t.id}
            className={`pointer-events-auto rounded-xl border p-3.5 shadow-lg dark:shadow-black/40 flex items-start gap-3 transition-all ${styles}`}
          >
            <Icon className={`w-4 h-4 shrink-0 mt-0.5 ${iconColor}`} />
            <div className="flex-1 min-w-0">
              <div className="text-xs font-semibold text-slate-900 dark:text-white">{t.title}</div>
              {t.description && (
                <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 leading-snug">
                  {t.description}
                </div>
              )}
            </div>
            <button
              type="button"
              onClick={() => onDismiss(t.id)}
              className="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
              aria-label="Dismiss notification"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        );
      })}
    </div>
  );
});

ToastStack.displayName = "ToastStack";

interface ConfirmDialogProps {
  open: boolean;
  title: string;
  description: string;
  confirmLabel?: string;
  destructive?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}

export const ConfirmDialog: React.FC<ConfirmDialogProps> = React.memo(
  ({
    open,
    title,
    description,
    confirmLabel = "Confirm",
    destructive = false,
    onConfirm,
    onCancel,
  }) => {
    useEffect(() => {
      if (!open) return;
      const onKey = (e: KeyboardEvent) => {
        if (e.key === "Escape") onCancel();
      };
      window.addEventListener("keydown", onKey);
      return () => window.removeEventListener("keydown", onKey);
    }, [open, onCancel]);

    if (!open) return null;

    return (
      <div
        role="dialog"
        aria-modal="true"
        onClick={(e) => {
          if (e.target === e.currentTarget) onCancel();
        }}
        className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 dark:bg-black/70 backdrop-blur-sm p-4"
      >
        <div className="ag-modal-in w-full max-w-md ag-glass-popover p-6 space-y-4">
          <div className="flex items-start gap-3">
            <div
              className={`w-9 h-9 rounded-lg flex items-center justify-center shrink-0 ${
                destructive
                  ? "bg-red-50 dark:bg-red-500/15 text-red-600 dark:text-red-400"
                  : "bg-cyan-50 dark:bg-cyan-500/15 text-cyan-600 dark:text-cyan-400"
              }`}
            >
              <AlertTriangle className="w-4 h-4" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white">{title}</h3>
              <p className="text-xs text-slate-600 dark:text-slate-400 mt-1 leading-relaxed">
                {description}
              </p>
            </div>
          </div>
          <div className="flex items-center justify-end gap-2.5 pt-2">
            <button
              type="button"
              onClick={onCancel}
              className="h-9 px-3.5 rounded-lg bg-slate-100 dark:bg-[#1A2333] hover:bg-slate-200 dark:hover:bg-[#243044] text-xs font-medium text-slate-700 dark:text-slate-200 transition-colors"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={onConfirm}
              className={`h-9 px-4 rounded-lg text-xs font-semibold transition-colors ${
                destructive
                  ? "bg-red-600 hover:bg-red-500 text-white"
                  : "bg-cyan-600 hover:bg-cyan-500 dark:bg-cyan-500 dark:hover:bg-cyan-400 text-white dark:text-[#0B0F19]"
              }`}
            >
              {confirmLabel}
            </button>
          </div>
        </div>
      </div>
    );
  }
);

ConfirmDialog.displayName = "ConfirmDialog";

export const StatusBadge: React.FC<{
  status: "ACTIVE" | "IDLE" | "REVOKED" | "EXPIRED" | "EXHAUSTED" | "ALLOWED" | "BLOCKED";
  size?: "sm" | "md";
}> = React.memo(({ status, size = "sm" }) => {
  const palette =
    status === "ACTIVE" || status === "ALLOWED"
      ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-500/30"
      : status === "REVOKED" || status === "BLOCKED"
        ? "bg-red-500/15 text-red-700 dark:text-red-400 border-red-500/30"
        : status === "EXPIRED" || status === "EXHAUSTED"
          ? "bg-amber-500/15 text-amber-800 dark:text-amber-300 border-amber-500/30"
          : "bg-slate-200/70 dark:bg-slate-700/40 text-slate-700 dark:text-slate-300 border-slate-300 dark:border-slate-600";

  const sizing = size === "md" ? "px-2.5 py-1 text-xs" : "px-2 py-0.5 text-[10px]";

  return (
    <span className={`rounded border font-mono font-semibold shrink-0 ${sizing} ${palette}`}>
      {status}
    </span>
  );
});

StatusBadge.displayName = "StatusBadge";

export const InfoTooltip: React.FC<{ label: string; text: string }> = React.memo(
  ({ label, text }) => (
    <span className="relative group inline-flex items-center align-middle ml-1">
      <button
        type="button"
        aria-label={label}
        className="text-slate-400 hover:text-cyan-600 dark:hover:text-cyan-400 focus:outline-none"
      >
        <HelpCircle className="w-3.5 h-3.5" />
      </button>
      <span
        role="tooltip"
        className="pointer-events-none opacity-0 group-hover:opacity-100 group-focus-within:opacity-100 transition-opacity duration-150 absolute bottom-full left-1/2 -translate-x-1/2 mb-2 w-60 p-2.5 rounded-lg bg-slate-900 dark:bg-[#1A2333] text-slate-100 border border-slate-700 dark:border-[#2C3A52] text-[11px] font-normal leading-relaxed shadow-xl z-40"
      >
        {text}
      </span>
    </span>
  )
);

InfoTooltip.displayName = "InfoTooltip";

export const EmptyState: React.FC<{
  icon: React.ReactNode;
  title: string;
  description: string;
  action?: React.ReactNode;
}> = React.memo(({ icon, title, description, action }) => (
  <div className="py-10 px-6 text-center rounded-xl border border-dashed border-slate-300/80 dark:border-white/[0.1] bg-slate-50/60 dark:bg-[#080C15]/50 backdrop-blur-sm">
    <div className="w-10 h-10 rounded-xl bg-white dark:bg-white/[0.04] border border-slate-200/80 dark:border-white/[0.08] text-slate-500 dark:text-slate-400 flex items-center justify-center mx-auto mb-3">
      {icon}
    </div>
    <div className="text-sm font-semibold text-slate-900 dark:text-white">{title}</div>
    <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 max-w-md mx-auto leading-relaxed">
      {description}
    </p>
    {action && <div className="mt-4 flex justify-center">{action}</div>}
  </div>
));

EmptyState.displayName = "EmptyState";
