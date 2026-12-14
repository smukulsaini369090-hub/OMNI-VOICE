"use client";

import { Menu, Mic, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { RELEASE_VERSION } from "@/data/omniData";

const NAV_LINKS = [
  { href: "#overview", label: "Overview" },
  { href: "#routines", label: "Voice Routines" },
  { href: "#security", label: "Security Sandbox" },
  { href: "#ecosystem", label: "4-OS Mesh" },
  { href: "#console", label: "Live Console" },
];

export default function Navbar() {
  const [open, setOpen] = useState(false);
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const closeRef = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    if (!open) return;
    closeRef.current?.focus();
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setOpen(false);
        triggerRef.current?.focus();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open]);

  return (
    <>
      <header className="sticky top-0 z-40 border-b border-white/10 bg-black/75 backdrop-blur-xl">
        <div className="mx-auto flex max-w-6xl items-center justify-between gap-4 px-4 sm:px-6 h-16">
          <a
            href="#overview"
            className="inline-flex items-center gap-2.5 py-2 text-sm font-semibold tracking-tight text-white cta-touch"
          >
            <span className="flex h-8 w-8 items-center justify-center rounded-xl bg-sky-400/15 border border-sky-400/35 text-sky-300">
              <Mic className="h-4 w-4" aria-hidden="true" />
            </span>
            <span>OMNI-VOICE</span>
            <span className="hidden sm:inline-block rounded-full border border-white/15 bg-white/5 px-2 py-0.5 text-[11px] font-mono text-slate-300">
              v{RELEASE_VERSION}
            </span>
          </a>

          <nav
            className="hidden md:flex items-center gap-6 text-sm text-slate-300"
            aria-label="Primary"
          >
            {NAV_LINKS.map((item) => (
              <a key={item.href} href={item.href} className="transition-colors hover:text-white">
                {item.label}
              </a>
            ))}
          </nav>

          <div className="flex items-center gap-2">
            <a
              href="#quickstart"
              className="hidden sm:inline-flex items-center rounded-full bg-white px-4 py-1.5 text-xs font-semibold text-slate-950 transition-opacity hover:opacity-90 cta-touch"
            >
              Download (v{RELEASE_VERSION})
            </a>
            <button
              ref={triggerRef}
              type="button"
              onClick={() => setOpen(true)}
              className="md:hidden inline-flex h-11 w-11 items-center justify-center rounded-xl border border-white/15 bg-white/5 text-slate-200 hover:text-white cursor-pointer"
              aria-label="Open navigation menu"
              aria-expanded={open}
            >
              <Menu className="h-5 w-5" aria-hidden="true" />
            </button>
          </div>
        </div>
      </header>

      {open && (
        <div
          className="fixed inset-0 z-50 md:hidden flex justify-end"
          role="dialog"
          aria-modal="true"
          aria-label="Navigation menu"
        >
          <button
            type="button"
            tabIndex={-1}
            aria-label="Close navigation menu backdrop"
            onClick={() => {
              setOpen(false);
              triggerRef.current?.focus();
            }}
            className="fixed inset-0 bg-black/85 backdrop-blur-md cursor-default"
          />
          <div className="relative z-10 w-72 max-w-[85vw] h-full bg-[#060911] border-l border-white/15 p-5 flex flex-col gap-3 shadow-2xl">
            <div className="flex items-center justify-between pb-3 border-b border-white/10">
              <span className="text-sm font-semibold text-white">OMNI-VOICE</span>
              <button
                ref={closeRef}
                type="button"
                onClick={() => {
                  setOpen(false);
                  triggerRef.current?.focus();
                }}
                className="inline-flex h-11 w-11 items-center justify-center rounded-xl border border-white/15 bg-white/5 text-slate-300 hover:text-white cursor-pointer"
                aria-label="Close navigation menu"
              >
                <X className="h-5 w-5" aria-hidden="true" />
              </button>
            </div>
            {NAV_LINKS.map((item) => (
              <a
                key={item.href}
                href={item.href}
                onClick={() => setOpen(false)}
                className="flex items-center rounded-xl px-3 py-3 text-sm text-slate-200 hover:bg-white/10 cta-touch"
              >
                {item.label}
              </a>
            ))}
            <button
              type="button"
              onClick={() => {
                setOpen(false);
                window.location.hash = "quickstart";
              }}
              className="mt-2 inline-flex items-center justify-center rounded-full bg-white px-4 py-2.5 text-sm font-semibold text-slate-950 cta-touch cursor-pointer"
            >
              Download (v{RELEASE_VERSION})
            </button>
          </div>
        </div>
      )}
    </>
  );
}
