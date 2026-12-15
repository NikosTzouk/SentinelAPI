import { useEffect, useRef, useState, type RefObject } from "react";
import { animate, stagger, type JSAnimation } from "animejs";

/**
 * Returns true if the user prefers reduced motion or if running in a headless/test
 * environment (e.g. jsdom) where matchMedia is absent.
 */
export function prefersReducedMotion(): boolean {
  if (typeof window === "undefined") return true;
  if (typeof window.matchMedia !== "function") return true;
  if (typeof navigator !== "undefined" && /jsdom/i.test(navigator.userAgent)) return true;
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

/**
 * Animates a group of child elements matching `selector` within `containerRef`
 * using a refined stagger entrance. Cleans up safely on unmount (StrictMode-safe).
 */
export function useStaggerEntrance(
  containerRef: RefObject<HTMLElement | null>,
  selector: string,
  triggerKey: string | number | boolean,
  options?: {
    duration?: number;
    staggerMs?: number;
    translateY?: number;
    delay?: number;
  },
) {
  const duration = options?.duration ?? 420;
  const staggerMs = options?.staggerMs ?? 48;
  const translateY = options?.translateY ?? 10;
  const delay = options?.delay ?? 0;

  useEffect(() => {
    if (!triggerKey || prefersReducedMotion()) return;
    const root = containerRef.current;
    if (!root) return;

    const nodes = Array.from(root.querySelectorAll<HTMLElement>(selector));
    if (!nodes.length) return;

    const anim: JSAnimation = animate(nodes, {
      opacity: [0, 1],
      translateY: [translateY, 0],
      duration,
      delay: stagger(staggerMs, { start: delay }),
      ease: "outExpo",
      onComplete: () => {
        nodes.forEach((n) => {
          n.style.opacity = "";
          n.style.transform = "";
        });
      },
    });

    return () => {
      anim.pause();
      nodes.forEach((n) => {
        n.style.opacity = "";
        n.style.transform = "";
      });
    };
  }, [containerRef, selector, triggerKey, duration, staggerMs, translateY, delay]);
}

/**
 * Fast, non-blocking page entrance transition keyed on route pathname.
 */
export function usePageTransition(ref: RefObject<HTMLElement | null>, routeKey: string) {
  useEffect(() => {
    if (prefersReducedMotion()) return;
    const el = ref.current;
    if (!el) return;

    const anim: JSAnimation = animate(el, {
      opacity: [0, 1],
      translateY: [8, 0],
      duration: 280,
      ease: "outCubic",
      onComplete: () => {
        el.style.opacity = "";
        el.style.transform = "";
      },
    });

    return () => {
      anim.pause();
      el.style.opacity = "";
      el.style.transform = "";
    };
  }, [ref, routeKey]);
}

/**
 * Subtle initial entrance for the navigation sidebar (StrictMode-safe).
 */
export function useSidebarEntrance(ref: RefObject<HTMLElement | null>) {
  useEffect(() => {
    if (prefersReducedMotion()) return;
    const el = ref.current;
    if (!el) return;

    const anim: JSAnimation = animate(el, {
      opacity: [0, 1],
      translateX: [-10, 0],
      duration: 340,
      ease: "outExpo",
      onComplete: () => {
        el.style.opacity = "";
        el.style.transform = "";
      },
    });

    return () => {
      anim.pause();
      el.style.opacity = "";
      el.style.transform = "";
    };
  }, [ref]);
}

/**
 * Smooth modal / drawer entrance animation (backdrop fade + panel scale/lift).
 */
export function useModalEntrance(
  panelRef: RefObject<HTMLElement | null>,
  backdropRef: RefObject<HTMLElement | null>,
  isOpen: boolean,
) {
  useEffect(() => {
    if (!isOpen || prefersReducedMotion()) return;
    const anims: JSAnimation[] = [];
    const backdropEl = backdropRef.current;
    const panelEl = panelRef.current;

    if (backdropEl) {
      anims.push(
        animate(backdropEl, {
          opacity: [0, 1],
          duration: 200,
          ease: "outQuad",
          onComplete: () => {
            backdropEl.style.opacity = "";
          },
        }),
      );
    }

    if (panelEl) {
      anims.push(
        animate(panelEl, {
          opacity: [0, 1],
          scale: [0.97, 1],
          translateY: [10, 0],
          duration: 260,
          ease: "outExpo",
          onComplete: () => {
            panelEl.style.opacity = "";
            panelEl.style.transform = "";
          },
        }),
      );
    }

    return () => {
      anims.forEach((a) => a.pause());
      if (backdropEl) backdropEl.style.opacity = "";
      if (panelEl) {
        panelEl.style.opacity = "";
        panelEl.style.transform = "";
      }
    };
  }, [panelRef, backdropRef, isOpen]);
}

/**
 * Animates a numeric KPI value smoothly using Anime.js.
 * Immediately returns the exact target value when reduced motion is active or in tests.
 */
export function useAnimatedNumber(target: number, duration = 560): number {
  const [display, setDisplay] = useState<number>(target);
  const prevRef = useRef<number>(prefersReducedMotion() ? target : 0);

  useEffect(() => {
    if (prefersReducedMotion()) {
      setDisplay(target);
      prevRef.current = target;
      return;
    }

    const state = { val: prevRef.current };
    const anim: JSAnimation = animate(state, {
      val: target,
      duration,
      ease: "outExpo",
      onUpdate: () => {
        setDisplay(Math.round(state.val));
      },
      onComplete: () => {
        setDisplay(target);
        prevRef.current = target;
      },
    });

    return () => {
      anim.pause();
      prevRef.current = target;
    };
  }, [target, duration]);

  return display;
}

/**
 * Ultra-subtle 3D perspective tilt + glass reflection highlight on hover.
 * Intended strictly for select KPI / overview cards — never for tables or forms.
 */
export function useSubtleTilt(ref: RefObject<HTMLElement | null>, maxTilt = 2.0) {
  useEffect(() => {
    if (prefersReducedMotion()) return;
    const el = ref.current;
    if (!el) return;

    const handleMove = (e: MouseEvent) => {
      const rect = el.getBoundingClientRect();
      if (!rect.width || !rect.height) return;

      const x = e.clientX - rect.left;
      const y = e.clientY - rect.top;
      const normX = (x / rect.width) * 2 - 1;
      const normY = (y / rect.height) * 2 - 1;

      const rotateY = normX * maxTilt;
      const rotateX = -normY * maxTilt;

      el.style.setProperty("--mouse-x", `${x}px`);
      el.style.setProperty("--mouse-y", `${y}px`);
      el.style.transform = `perspective(900px) rotateX(${rotateX.toFixed(2)}deg) rotateY(${rotateY.toFixed(2)}deg) translateY(-2px)`;
    };

    const handleLeave = () => {
      el.style.transform = "perspective(900px) rotateX(0deg) rotateY(0deg) translateY(0px)";
    };

    el.addEventListener("mousemove", handleMove, { passive: true });
    el.addEventListener("mouseleave", handleLeave, { passive: true });

    return () => {
      el.removeEventListener("mousemove", handleMove);
      el.removeEventListener("mouseleave", handleLeave);
    };
  }, [ref, maxTilt]);
}
