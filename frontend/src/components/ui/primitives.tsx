import React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "../../utils/cn";
import type { FindingStatus, SeverityLevel } from "../../types/api";

const buttonVariants = cva(
  "inline-flex items-center justify-center gap-2 rounded-md text-xs font-medium transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-sky-400 disabled:pointer-events-none disabled:opacity-50",
  {
    variants: {
      variant: {
        primary: "bg-sky-500 text-slate-950 hover:bg-sky-400 font-semibold shadow-sm",
        secondary:
          "bg-slate-800/90 text-slate-100 border border-slate-700/80 hover:bg-slate-800 hover:border-slate-600",
        outline:
          "border border-slate-800 bg-transparent text-slate-200 hover:bg-slate-900 hover:text-white",
        danger: "bg-rose-500/15 text-rose-300 border border-rose-500/30 hover:bg-rose-500/25",
        ghost: "text-slate-400 hover:text-slate-100 hover:bg-slate-800/60",
      },
      size: {
        sm: "h-7 px-2.5 text-xs",
        md: "h-8 px-3.5 text-xs",
        lg: "h-9 px-4 text-sm",
      },
    },
    defaultVariants: {
      variant: "primary",
      size: "md",
    },
  },
);

export interface ButtonProps
  extends React.ButtonHTMLAttributes<HTMLButtonElement>, VariantProps<typeof buttonVariants> {}

export function Button({ className, variant, size, ...props }: ButtonProps) {
  return <button className={cn(buttonVariants({ variant, size }), className)} {...props} />;
}

export function Card({ className, children, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      className={cn(
        "rounded-lg border border-slate-800/90 bg-[#0d1119] text-slate-100 shadow-sm",
        className,
      )}
      {...props}
    >
      {children}
    </div>
  );
}

export function Input({ className, ...props }: React.InputHTMLAttributes<HTMLInputElement>) {
  return (
    <input
      className={cn(
        "h-8 w-full rounded-md border border-slate-800 bg-[#090c12] px-3 text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500/70 focus:outline-none focus:ring-1 focus:ring-sky-500/40",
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
        "h-8 rounded-md border border-slate-800 bg-[#090c12] px-2.5 text-xs text-slate-100 focus:border-sky-500/70 focus:outline-none focus:ring-1 focus:ring-sky-500/40",
        className,
      )}
      {...props}
    >
      {children}
    </select>
  );
}

export function SeverityBadge({ severity }: { severity: SeverityLevel | string }) {
  const styles: Record<string, string> = {
    Critical: "bg-rose-500/15 text-rose-300 border-rose-500/35",
    High: "bg-orange-500/15 text-orange-300 border-orange-500/35",
    Medium: "bg-amber-500/15 text-amber-300 border-amber-500/35",
    Low: "bg-sky-500/15 text-sky-300 border-sky-500/35",
    Informational: "bg-slate-500/15 text-slate-300 border-slate-600/40",
  };
  return (
    <span
      className={cn(
        "inline-flex items-center rounded border px-2 py-0.5 text-[11px] font-medium tracking-tight",
        styles[severity] || styles.Informational,
      )}
    >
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
    Open: "bg-rose-500/10 text-rose-300 border-rose-500/30",
    "In Progress": "bg-sky-500/10 text-sky-300 border-sky-500/30",
    Fixed: "bg-indigo-500/15 text-indigo-300 border-indigo-500/35",
    Verified: "bg-emerald-500/15 text-emerald-300 border-emerald-500/35",
    Reopened: "bg-orange-500/15 text-orange-300 border-orange-500/35",
    "Accepted Risk": "bg-slate-500/15 text-slate-300 border-slate-600/40",
  };
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] font-medium",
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
      <span className="inline-flex items-center rounded border border-slate-800 bg-slate-900/80 px-2 py-0.5 font-mono text-[11px] text-slate-400">
        NOT RUN
      </span>
    );
  }
  const map: Record<string, string> = {
    PASS: "bg-emerald-500/15 text-emerald-300 border-emerald-500/35",
    FAIL: "bg-rose-500/15 text-rose-300 border-rose-500/35",
    ERROR: "bg-orange-500/15 text-orange-300 border-orange-500/35",
    SKIPPED: "bg-slate-500/15 text-slate-300 border-slate-600/40",
  };
  return (
    <span
      className={cn(
        "inline-flex items-center rounded border px-2 py-0.5 font-mono text-[11px] font-semibold",
        map[status] || map.SKIPPED,
      )}
    >
      {status}
    </span>
  );
}

export function MethodBadge({ method }: { method: string }) {
  const map: Record<string, string> = {
    GET: "text-sky-300 bg-sky-500/10 border-sky-500/25",
    POST: "text-emerald-300 bg-emerald-500/10 border-emerald-500/25",
    PUT: "text-amber-300 bg-amber-500/10 border-amber-500/25",
    PATCH: "text-indigo-300 bg-indigo-500/10 border-indigo-500/25",
    DELETE: "text-rose-300 bg-rose-500/10 border-rose-500/25",
    OPTIONS: "text-slate-300 bg-slate-500/10 border-slate-600/30",
  };
  return (
    <span
      className={cn(
        "inline-flex w-14 justify-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold",
        map[method.toUpperCase()] || map.OPTIONS,
      )}
    >
      {method.toUpperCase()}
    </span>
  );
}
