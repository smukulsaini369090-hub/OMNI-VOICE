import type { Metadata, Viewport } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "OMNI-VOICE · Sub-800ms Spatial Voice OS Controller",
  description:
    "100% hands-free voice operating system controller powered by native Gemini 3.8 Live Speech-to-Speech, local ONNX barge-in, 21 universal MCP tools, and a deterministic 3-tier security sandbox.",
  keywords: [
    "OMNI-VOICE",
    "Gemini Live",
    "Model Context Protocol",
    "MCP",
    "Voice OS Controller",
    "FastAPI",
    "Ollama",
  ],
  openGraph: {
    title: "OMNI-VOICE · Spatial Voice OS Controller",
    description:
      "Speak once. Orchestrate Windows, Android, macOS, and Linux through a verified 3-tier security sandbox.",
    type: "website",
  },
  icons: {
    icon: [
      { url: "/icon.svg", type: "image/svg+xml" },
      { url: "/favicon.ico", sizes: "any" },
    ],
    shortcut: "/favicon.ico",
    apple: [{ url: "/apple-touch-icon.png", sizes: "180x180", type: "image/png" }],
  },
  manifest: "/manifest.webmanifest",
};

export const viewport: Viewport = {
  themeColor: "#000000",
  width: "device-width",
  initialScale: 1,
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body className="antialiased selection:bg-sky-400/30 selection:text-white">{children}</body>
    </html>
  );
}
