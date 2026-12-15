import React, { useEffect, useRef } from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { AlertCircle, CheckCircle2, Info, X } from "lucide-react";
import { cn } from "../../utils/cn";
import type { FindingStatus, SeverityLevel } from "../../types/api";
import { useAnimatedNumber, useModalEntrance, useSubtleTilt } from "../../hooks/useMotion";

const buttonVariants = cva(
  "inline-flex shrink-0 items-center justify-center gap-2 whitespace-nowrap rounded-lg text-xs font-medium tracking-[-0.01em] transition-all duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#6C8CFF]/50 focus-visible:ring-offset-1 focus-visible:ring-offset-[#090B10] disabled:pointer-events-none disabled:opacity-45 active:scale-[0.985]",
  {
    variants: {
      variant: {
        primary:
          "bg-[#6C8CFF] text-[#090B10] font-semibold shadow-[0_1px_0_rgba(255,255,255,0.28)_inset,0_6px_20px_-6px_rgba(108,140,255,0.55)] hover:bg-[#7F9CFF]",
        secondary:
          "bg-white/[0.045] text-[#F1F3F7] border border-white/[0.09] shadow-[0_1px_0_rgba(255,255,255,0.04)_inset] hover:bg-white/[0.08] hover:border-white/[0.15]",
        outline:
          "border border-white/[0.09] bg-transparent text-[#D6DBE5] hover:bg-white/[0.05] hover:text-[#F1F3F7] hover:border-white/[0.16]",
        danger:
          "bg-[#E56472]/[0.12] text-[#F396A0] border border-[#E56472]/25 hover:bg-[#E56472]/[0.2] hover:border-[#E56472]/40",
        ghost: "text-[#929AAA] hover:text-[#F1F3F7] hover:bg-white/[0.05]",
      },
      size: {
        sm: "h-7 px-2.5 text-[11px]",
        md: "h-8 px-3.5 text-xs",
        lg: "h-9 px-4 text-[13px]",
        icon: "h-8 w-8 p-0",
      },
    },
    defaultVariants: {
      variant: "primary",
      size: "md",
    },
  },
);

export interface ButtonProps
  extends React.ButtonHTMLAttributes<HTMLButtonElement>,
    VariantProps<typeof buttonVariants> {}

export function Button({ className, variant, size, ...props }: ButtonProps) {
  return <button className={cn(buttonVariants({ variant, size }), className)} {...props} />;
}

export function Card({ className, children, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div className={cn("glass-panel rounded-xl text-[#F1F3F7]", className)} {...props}>
      {children}
    </div>
  );
}

export interface InteractiveCardProps extends React.HTMLAttributes<HTMLDivElement> {
  tilt?: boolean;
  maxTilt?: number;
}

export function InteractiveCard({
  className,
  children,
  tilt = true,
  maxTilt = 2.0,
  ...props
}: InteractiveCardProps) {
  const ref = useRef<HTMLDivElement>(null);
  useSubtleTilt(ref, tilt ? maxTilt : 0);

  return (
    <div
      ref={ref}
      className={cn(
        "glass-panel glass-card-interactive rounded-xl text-[#F1F3F7] transition-transform duration-200 ease-out",
        className,
      )}
      {...props}
    >
      {children}
    </div>
  );
}

export function TableShell({ className, children, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div className={cn("glass-table-shell overflow-hidden rounded-xl", className)} {...props}>
      <div className="overflow-x-auto">{children}</div>
    </div>
  );
}

export function Input({ className, ...props }: React.InputHTMLAttributes<HTMLInputElement>) {
  return (
    <input
      className={cn(
        "h-8.5 h-[34px] w-full rounded-lg border border-white/[0.08] bg-[#090B10]/75 px-3 text-xs text-[#F1F3F7] placeholder:text-[#626D7E] transition-colors duration-150 hover:border-white/[0.14] focus:border-[#6C8CFF]/60 focus:outline-none focus:ring-2 focus:ring-[#6C8CFF]/20 disabled:cursor-not-allowed disabled:opacity-55",
        className,
      )}
      {...props}
    />
  );
}

export function Select({
  className,
  children,
  ...props
}: React.SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select
      className={cn(
        "h-[34px] rounded-lg border border-white/[0.08] bg-[#090B10]/75 px-2.5 py-0 text-xs leading-normal text-[#F1F3F7] transition-colors duration-150 hover:border-white/[0.14] focus:border-[#6C8CFF]/60 focus:outline-none focus:ring-2 focus:ring-[#6C8CFF]/20 disabled:cursor-not-allowed disabled:opacity-55",
        className,
      )}
      {...props}
    >
      {children}
    </select>
  );
}

export function SeverityBadge({ severity }: { severity: SeverityLevel | string }) {
  const styles: Record<string, { badge: string; dot: string }> = {
    Critical: {
      badge: "bg-[#E56472]/[0.12] text-[#F495A0] border-[#E56472]/25",
      dot: "bg-[#E56472]",
    },
    High: {
      badge: "bg-[#EA8857]/[0.12] text-[#F5AE87] border-[#EA8857]/25",
      dot: "bg-[#EA8857]",
    },
    Medium: {
      badge: "bg-[#E5AD55]/[0.12] text-[#F1C980] border-[#E5AD55]/25",
      dot: "bg-[#E5AD55]",
    },
    Low: {
      badge: "bg-[#6C8CFF]/[0.12] text-[#A2B8FF] border-[#6C8CFF]/25",
      dot: "bg-[#6C8CFF]",
    },
    Informational: {
      badge: "bg-white/[0.05] text-[#929AAA] border-white/[0.09]",
      dot: "bg-[#626D7E]",
    },
  };
  const s = styles[severity] || styles.Informational;

  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[11px] font-medium tracking-[-0.01em]",
        s.badge,
      )}
    >
      <span className={cn("h-1.5 w-1.5 rounded-full", s.dot)} aria-hidden="true" />
      {severity}
    </span>
  );
}

export function StatusBadge({
  status,
  verified,
}: {
  status: FindingStatus | string;
  verified?: boolean;
}) {
  const styles: Record<string, string> = {
    Open: "bg-[#E56472]/[0.1] text-[#F495A0] border-[#E56472]/25",
    "In Progress": "bg-[#6C8CFF]/[0.11] text-[#A2B8FF] border-[#6C8CFF]/25",
    Fixed: "bg-[#8B85FF]/[0.12] text-[#BCB8FF] border-[#8B85FF]/25",
    Verified: "bg-[#46C893]/[0.12] text-[#7BE0B5] border-[#46C893]/25",
    Reopened: "bg-[#EA8857]/[0.12] text-[#F5AE87] border-[#EA8857]/25",
    "Accepted Risk": "bg-white/[0.05] text-[#929AAA] border-white/[0.1]",
  };
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] font-medium tracking-[-0.01em]",
        styles[status] || styles.Open,
      )}
    >
      {status}
      {verified && status === "Verified" ? " (Retested)" : ""}
    </span>
  );
}

export function TestStatusBadge({ status }: { status?: string | null }) {
  if (!status) {
    return (
      <span className="inline-flex items-center rounded-md border border-white/[0.07] bg-white/[0.03] px-2 py-0.5 font-mono text-[10px] font-medium text-[#626D7E]">
        NOT RUN
      </span>
    );
  }
  const map: Record<string, string> = {
    PASS: "bg-[#46C893]/[0.12] text-[#7BE0B5] border-[#46C893]/25",
    FAIL: "bg-[#E56472]/[0.12] text-[#F495A0] border-[#E56472]/25",
    ERROR: "bg-[#EA8857]/[0.12] text-[#F5AE87] border-[#EA8857]/25",
    SKIPPED: "bg-white/[0.05] text-[#929AAA] border-white/[0.09]",
  };
  return (
    <span
      className={cn(
        "inline-flex items-center rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold tracking-wide",
        map[status] || map.SKIPPED,
      )}
    >
      {status}
    </span>
  );
}

export function MethodBadge({ method }: { method: string }) {
  const map: Record<string, string> = {
    GET: "text-[#9AB4FF] bg-[#6C8CFF]/[0.1] border-[#6C8CFF]/20",
    POST: "text-[#7BE0B5] bg-[#46C893]/[0.1] border-[#46C893]/20",
    PUT: "text-[#F1C980] bg-[#E5AD55]/[0.1] border-[#E5AD55]/20",
    PATCH: "text-[#C0BAFF] bg-[#8B85FF]/[0.1] border-[#8B85FF]/20",
    DELETE: "text-[#F495A0] bg-[#E56472]/[0.1] border-[#E56472]/20",
    OPTIONS: "text-[#929AAA] bg-white/[0.05] border-white/[0.09]",
  };
  return (
    <span
      className={cn(
        "inline-flex w-[52px] shrink-0 justify-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold tracking-wide",
        map[method.toUpperCase()] || map.OPTIONS,
      )}
    >
      {method.toUpperCase()}
    </span>
  );
}

export function AlertBanner({
  variant = "info",
  children,
  onDismiss,
  className,
}: {
  variant?: "error" | "success" | "info";
  children: React.ReactNode;
  onDismiss?: () => void;
  className?: string;
}) {
  const styles = {
    error: "border-[#E56472]/25 bg-[#E56472]/[0.09] text-[#F4A3AC]",
    success: "border-[#46C893]/25 bg-[#46C893]/[0.09] text-[#8CE6C0]",
    info: "border-[#6C8CFF]/25 bg-[#6C8CFF]/[0.09] text-[#B3C5FF]",
  };
  const Icon = variant === "error" ? AlertCircle : variant === "success" ? CheckCircle2 : Info;

  return (
    <div
      role={variant === "error" ? "alert" : "status"}
      className={cn(
        "flex items-center justify-between gap-3 rounded-xl border px-3.5 py-2.5 text-xs backdrop-blur-md",
        styles[variant],
        className,
      )}
    >
      <div className="flex items-center gap-2.5 min-w-0">
        <Icon className="h-4 w-4 shrink-0" />
        <span className="leading-relaxed">{children}</span>
      </div>
      {onDismiss && (
        <button
          type="button"
          onClick={onDismiss}
          aria-label="Dismiss message"
          className="rounded-md p-1 opacity-70 transition-opacity hover:opacity-100"
        >
          <X className="h-3.5 w-3.5" />
        </button>
      )}
    </div>
  );
}

export function PageHeader({
  title,
  description,
  badge,
  actions,
}: {
  title: string;
  description: string;
  badge?: React.ReactNode;
  actions?: React.ReactNode;
}) {
  return (
    <header className="flex flex-wrap items-end justify-between gap-4 pb-1">
      <div className="space-y-1 min-w-0">
        <div className="flex flex-wrap items-center gap-2.5">
          <h1 className="text-[20px] font-semibold tracking-[-0.02em] text-[#F1F3F7]">{title}</h1>
          {badge}
        </div>
        <p className="max-w-2xl text-xs leading-relaxed text-[#929AAA]">{description}</p>
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </header>
  );
}

export function EmptyState({
  icon,
  title,
  description,
  action,
}: {
  icon?: React.ReactNode;
  title: string;
  description: React.ReactNode;
  action?: React.ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center px-6 py-12 text-center">
      {icon && (
        <div className="mb-3 flex h-10 w-10 items-center justify-center rounded-xl border border-white/[0.08] bg-white/[0.03] text-[#929AAA]">
          {icon}
        </div>
      )}
      <div className="text-xs font-medium text-[#F1F3F7]">{title}</div>
      <div className="mt-1 max-w-md text-xs leading-relaxed text-[#626D7E]">{description}</div>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function SkeletonBlock({ className }: { className?: string }) {
  return <div className={cn("skeleton-shimmer rounded-lg", className)} aria-hidden="true" />;
}

export function AnimatedNumber({ value, className }: { value: number; className?: string }) {
  const animated = useAnimatedNumber(value);
  return <span className={cn("tabular-nums", className)}>{animated}</span>;
}

export function Modal({
  open,
  onClose,
  title,
  description,
  children,
  maxWidth = "max-w-2xl",
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  description?: string;
  children: React.ReactNode;
  maxWidth?: string;
}) {
  const panelRef = useRef<HTMLDivElement>(null);
  const backdropRef = useRef<HTMLDivElement>(null);

  useModalEntrance(panelRef, backdropRef, open);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="sentinel-modal-title"
    >
      <div
        ref={backdropRef}
        className="fixed inset-0 bg-[#05070B]/75 backdrop-blur-sm"
        onClick={onClose}
      />
      <div
        ref={panelRef}
        className={cn(
          "glass-modal relative z-10 flex max-h-[86vh] w-full flex-col overflow-hidden rounded-2xl text-[#F1F3F7]",
          maxWidth,
        )}
      >
        <div className="flex shrink-0 items-start justify-between gap-4 border-b border-white/[0.07] px-6 py-4">
          <div>
            <h2 id="sentinel-modal-title" className="text-sm font-semibold text-[#F1F3F7]">
              {title}
            </h2>
            {description && <p className="mt-0.5 text-xs text-[#929AAA]">{description}</p>}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close modal"
            className="rounded-lg p-1.5 text-[#929AAA] transition-colors hover:bg-white/[0.06] hover:text-[#F1F3F7]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
        <div className="overflow-y-auto px-6 py-5">{children}</div>
      </div>
    </div>
  );
}
