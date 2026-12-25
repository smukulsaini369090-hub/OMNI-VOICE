import type { MetadataRoute } from "next";

export default function manifest(): MetadataRoute.Manifest {
  return {
    name: "OMNI-VOICE",
    short_name: "OMNI-VOICE",
    description:
      "100% hands-free spatial voice operating system controller powered by native Speech-to-Speech and 21 universal MCP tools.",
    start_url: "/",
    display: "standalone",
    background_color: "#04070F",
    theme_color: "#0B1324",
    icons: [
      {
        src: "/icon.svg",
        sizes: "any",
        type: "image/svg+xml",
      },
      {
        src: "/apple-touch-icon.png",
        sizes: "180x180",
        type: "image/png",
      },
    ],
  };
}
