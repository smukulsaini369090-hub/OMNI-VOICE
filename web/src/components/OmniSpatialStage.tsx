"use client";

import React, { useEffect, useRef, useState } from "react";
import * as THREE from "three";
import { VOICE_MODES, type VoiceModeId, type VoiceModeSpec } from "@/data/omniData";

const VERTEX_SHADER = `
uniform float uTime;
uniform float uEnergy;
varying vec3 vNormal;
varying vec3 vViewPos;
varying float vDisplacement;

float harmonicWave(vec3 p, float t) {
  float a = sin(p.x * 3.1 + t * 1.45) * cos(p.y * 2.8 - t * 1.15);
  float b = sin(p.z * 3.6 + t * 1.75) * cos(p.x * 2.2 + t * 0.9);
  return (a + b) * 0.5;
}

void main() {
  float wave = harmonicWave(position, uTime);
  float disp = wave * (0.045 + uEnergy * 0.14);
  vDisplacement = disp;
  vec3 displaced = position + normal * disp;
  vec4 mvPosition = modelViewMatrix * vec4(displaced, 1.0);
  vViewPos = -mvPosition.xyz;
  vNormal = normalize(normalMatrix * normal);
  gl_Position = projectionMatrix * mvPosition;
}
`;

const FRAGMENT_SHADER = `
uniform vec3 uAccent;
uniform vec3 uCoreColor;
uniform float uEnergy;
varying vec3 vNormal;
varying vec3 vViewPos;
varying float vDisplacement;

void main() {
  vec3 N = normalize(vNormal);
  vec3 V = normalize(vViewPos);
  float fresnel = pow(1.0 - max(dot(N, V), 0.0), 2.8);
  float shimmer = smoothstep(-0.08, 0.16, vDisplacement);
  vec3 base = mix(uCoreColor, uAccent, shimmer * (0.35 + uEnergy * 0.4));
  vec3 rim = uAccent * fresnel * (0.85 + uEnergy * 0.65);
  vec3 col = base * (0.38 + 0.62 * max(dot(N, normalize(vec3(0.5, 0.8, 0.7))), 0.0)) + rim;
  float alpha = clamp(0.76 + fresnel * 0.24, 0.0, 1.0);
  gl_FragColor = vec4(col, alpha);
}
`;

interface OmniSpatialStageProps {
  activeMode: VoiceModeId;
  onModeChange: (mode: VoiceModeId) => void;
}

export default function OmniSpatialStage({
  activeMode,
  onModeChange,
}: OmniSpatialStageProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const modeRef = useRef<VoiceModeSpec>(
    VOICE_MODES.find((m) => m.id === activeMode) ?? VOICE_MODES[0]
  );
  const [webglUnavailable, setWebglUnavailable] = useState(false);

  const currentSpec =
    VOICE_MODES.find((m) => m.id === activeMode) ?? VOICE_MODES[0];

  useEffect(() => {
    modeRef.current = currentSpec;
  }, [currentSpec]);

  useEffect(() => {
    const host = containerRef.current;
    if (!host) return;

    const prefersReduced =
      typeof window !== "undefined" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    let renderer: THREE.WebGLRenderer | null = null;
    try {
      renderer = new THREE.WebGLRenderer({
        antialias: true,
        alpha: true,
        powerPreference: "high-performance",
      });
    } catch {
      setWebglUnavailable(true);
      return;
    }

    const canvas = renderer.domElement;
    canvas.style.width = "100%";
    canvas.style.height = "100%";
    canvas.style.display = "block";
    host.appendChild(canvas);

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(
      40,
      Math.max(1, host.clientWidth) / Math.max(1, host.clientHeight),
      0.1,
      50
    );
    camera.position.set(0, 0.2, 6.1);

    const setSize = () => {
      const w = Math.max(1, host.clientWidth);
      const h = Math.max(1, host.clientHeight);
      if (renderer) {
        renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
        renderer.setSize(w, h, false);
      }
      camera.aspect = w / h;
      camera.position.z = w < 520 ? 7.2 : 6.1;
      camera.updateProjectionMatrix();
    };
    setSize();

    // Soft Apple hardware studio lighting
    const keyLight = new THREE.DirectionalLight(0xffffff, 2.2);
    keyLight.position.set(4, 5, 6);
    scene.add(keyLight);

    const rimLight = new THREE.DirectionalLight(0x38bdf8, 1.5);
    rimLight.position.set(-5, -2, -4);
    scene.add(rimLight);

    const ambientLight = new THREE.AmbientLight(0x94a3b8, 0.55);
    scene.add(ambientLight);

    const rig = new THREE.Group();
    scene.add(rig);

    // Core harmonic voice sphere
    const coreGeo = new THREE.IcosahedronGeometry(1.16, 5);
    const coreMat = new THREE.ShaderMaterial({
      vertexShader: VERTEX_SHADER,
      fragmentShader: FRAGMENT_SHADER,
      transparent: true,
      uniforms: {
        uTime: { value: 0 },
        uEnergy: { value: modeRef.current.energy },
        uAccent: { value: new THREE.Color(modeRef.current.accentHex) },
        uCoreColor: { value: new THREE.Color("#0f172a") },
      },
    });
    const coreMesh = new THREE.Mesh(coreGeo, coreMat);
    rig.add(coreMesh);

    // Brushed titanium orbital rings
    const ringGeo1 = new THREE.TorusGeometry(1.86, 0.018, 24, 140);
    const ringMat1 = new THREE.MeshStandardMaterial({
      color: 0xe2e8f0,
      metalness: 0.9,
      roughness: 0.18,
      transparent: true,
      opacity: 0.65,
    });
    const ring1 = new THREE.Mesh(ringGeo1, ringMat1);
    ring1.rotation.set(Math.PI * 0.36, 0.25, 0);
    rig.add(ring1);

    const ringGeo2 = new THREE.TorusGeometry(2.28, 0.012, 20, 140);
    const ringMat2 = new THREE.MeshStandardMaterial({
      color: 0x38bdf8,
      metalness: 0.78,
      roughness: 0.22,
      transparent: true,
      opacity: 0.42,
    });
    const ring2 = new THREE.Mesh(ringGeo2, ringMat2);
    ring2.rotation.set(-Math.PI * 0.28, -0.4, 0.35);
    rig.add(ring2);

    const ringGeo3 = new THREE.TorusGeometry(2.68, 0.008, 16, 128);
    const ringMat3 = new THREE.MeshStandardMaterial({
      color: 0x94a3b8,
      metalness: 0.85,
      roughness: 0.3,
      transparent: true,
      opacity: 0.28,
    });
    const ring3 = new THREE.Mesh(ringGeo3, ringMat3);
    ring3.rotation.set(Math.PI * 0.48, 0.1, -0.2);
    rig.add(ring3);

    // 4 OS Spoke satellites
    const nodeGeo = new THREE.SphereGeometry(0.085, 24, 24);
    const nodeColors = [0x38bdf8, 0x34d399, 0xe2e8f0, 0xfbbf24];
    const spokeNodes: Array<{
      mesh: THREE.Mesh;
      mat: THREE.MeshStandardMaterial;
      radius: number;
      speed: number;
      phase: number;
      tilt: number;
    }> = nodeColors.map((hex, i) => {
      const mat = new THREE.MeshStandardMaterial({
        color: hex,
        emissive: hex,
        emissiveIntensity: 0.55,
        metalness: 0.4,
        roughness: 0.2,
      });
      const mesh = new THREE.Mesh(nodeGeo, mat);
      rig.add(mesh);
      return {
        mesh,
        mat,
        radius: 1.88 + (i % 2) * 0.42,
        speed: 0.35 + i * 0.11,
        phase: (i * Math.PI) / 2,
        tilt: (i - 1.5) * 0.32,
      };
    });

    // Subtle acoustic dust field (pre-allocated)
    const particleCount = 180;
    const positions = new Float32Array(particleCount * 3);
    for (let i = 0; i < particleCount; i += 1) {
      const theta = (i / particleCount) * Math.PI * 2;
      const phi = Math.acos(1 - (2 * ((i * 37) % particleCount)) / particleCount);
      const r = 2.0 + ((i * 13) % 100) * 0.015;
      positions[i * 3] = r * Math.sin(phi) * Math.cos(theta);
      positions[i * 3 + 1] = r * Math.sin(phi) * Math.sin(theta);
      positions[i * 3 + 2] = r * Math.cos(phi);
    }
    const ptsGeo = new THREE.BufferGeometry();
    ptsGeo.setAttribute("position", new THREE.BufferAttribute(positions, 3));
    const ptsMat = new THREE.PointsMaterial({
      color: 0x7dd3fc,
      size: 0.024,
      transparent: true,
      opacity: 0.45,
    });
    const pts = new THREE.Points(ptsGeo, ptsMat);
    rig.add(pts);

    let pointerX = 0;
    let pointerY = 0;
    const onPointerMove = (ev: PointerEvent) => {
      const rect = host.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) return;
      pointerX = ((ev.clientX - rect.left) / rect.width) * 2 - 1;
      pointerY = ((ev.clientY - rect.top) / rect.height) * 2 - 1;
    };
    window.addEventListener("pointermove", onPointerMove, { passive: true });

    let resizeObserver: ResizeObserver | null = null;
    if (typeof ResizeObserver !== "undefined") {
      resizeObserver = new ResizeObserver(setSize);
      resizeObserver.observe(host);
    }

    let isLost = false;
    const onLost = (ev: Event) => {
      ev.preventDefault();
      isLost = true;
    };
    const onRestored = () => {
      isLost = false;
      setSize();
    };
    canvas.addEventListener("webglcontextlost", onLost);
    canvas.addEventListener("webglcontextrestored", onRestored);

    const targetColor = new THREE.Color();
    let curEnergy = modeRef.current.energy;
    let clockTime = 0;
    let lastTs = performance.now();
    let rafId = 0;

    const tick = (now: number) => {
      const dt = Math.min(0.05, Math.max(0.001, (now - lastTs) / 1000));
      lastTs = now;

      if (!isLost && renderer) {
        const spec = modeRef.current;
        curEnergy += (spec.energy - curEnergy) * Math.min(1, dt * 6.0);
        targetColor.set(spec.accentHex);
        (coreMat.uniforms.uAccent.value as THREE.Color).lerp(
          targetColor,
          Math.min(1, dt * 5.0)
        );
        ringMat2.color.lerp(targetColor, Math.min(1, dt * 5.0));

        if (!prefersReduced) {
          clockTime += dt * (0.65 + spec.ringSpeed * 0.75);
          coreMat.uniforms.uTime.value = clockTime;
          coreMat.uniforms.uEnergy.value = curEnergy;

          ring1.rotation.z += dt * (0.2 + spec.ringSpeed * 0.25);
          ring2.rotation.z -= dt * (0.16 + spec.ringSpeed * 0.22);
          ring3.rotation.y += dt * 0.14;
          pts.rotation.y += dt * 0.08;

          for (const sn of spokeNodes) {
            const ang = clockTime * sn.speed + sn.phase;
            sn.mesh.position.set(
              Math.cos(ang) * sn.radius,
              Math.sin(ang * 0.9) * 0.72 + sn.tilt,
              Math.sin(ang) * sn.radius
            );
          }

          rig.rotation.y += (pointerX * 0.26 - rig.rotation.y) * Math.min(1, dt * 4.0);
          rig.rotation.x += (-pointerY * 0.18 - rig.rotation.x) * Math.min(1, dt * 4.0);
        }

        renderer.render(scene, camera);
      }
      if (!prefersReduced) {
        rafId = window.requestAnimationFrame(tick);
      }
    };

    if (prefersReduced) {
      tick(performance.now());
    } else {
      rafId = window.requestAnimationFrame(tick);
    }

    return () => {
      window.cancelAnimationFrame(rafId);
      window.removeEventListener("pointermove", onPointerMove);
      if (resizeObserver) resizeObserver.disconnect();
      canvas.removeEventListener("webglcontextlost", onLost);
      canvas.removeEventListener("webglcontextrestored", onRestored);

      coreGeo.dispose();
      coreMat.dispose();
      ringGeo1.dispose();
      ringMat1.dispose();
      ringGeo2.dispose();
      ringMat2.dispose();
      ringGeo3.dispose();
      ringMat3.dispose();
      nodeGeo.dispose();
      for (const sn of spokeNodes) sn.mat.dispose();
      ptsGeo.dispose();
      ptsMat.dispose();

      renderer?.dispose();
      if (canvas.parentElement === host) {
        host.removeChild(canvas);
      }
    };
  }, []);

  return (
    <div className="relative flex flex-col items-center w-full">
      <div
        ref={containerRef}
        className="relative w-full h-[340px] sm:h-[430px] lg:h-[500px] rounded-3xl overflow-hidden apple-glass"
        role="region"
        aria-label={`Interactive 3D OMNI-VOICE acoustic orb currently in ${currentSpec.label} state`}
      >
        {/* Ambient radial core halo */}
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0"
          style={{
            background: `radial-gradient(48% 48% at 50% 48%, ${currentSpec.accentHex}22 0%, transparent 72%)`,
          }}
        />

        {/* Static fallback if WebGL is disabled */}
        {webglUnavailable && (
          <div className="absolute inset-0 flex items-center justify-center">
            <div
              className="w-48 h-48 rounded-full border border-sky-400/50 flex items-center justify-center"
              style={{
                background: `radial-gradient(circle, ${currentSpec.accentHex}44 0%, rgba(15,23,42,0.9) 70%)`,
              }}
            >
              <span className="text-xs font-mono tracking-widest uppercase text-slate-200">
                {currentSpec.fsmState}
              </span>
            </div>
          </div>
        )}

        {/* Top-left Dynamic Telemetry Pill */}
        <div className="pointer-events-none absolute top-4 left-4 right-4 flex flex-wrap items-center justify-between gap-2">
          <div className="inline-flex items-center gap-2 rounded-full bg-black/55 backdrop-blur-md border border-white/10 px-3.5 py-1.5 text-xs">
            <span
              className="h-2 w-2 rounded-full"
              style={{ backgroundColor: currentSpec.accentHex }}
            />
            <span className="font-mono text-slate-200">{currentSpec.fsmState}</span>
          </div>
          <div className="inline-flex items-center rounded-full bg-black/55 backdrop-blur-md border border-white/10 px-3.5 py-1.5 text-xs font-mono tabular-nums text-sky-300">
            {currentSpec.badgeText}
          </div>
        </div>

        {/* Bottom Caption Overlay */}
        <div className="pointer-events-none absolute bottom-4 left-4 right-4 flex justify-center">
          <p className="max-w-lg text-center text-xs sm:text-sm text-slate-200 bg-black/60 backdrop-blur-md border border-white/10 rounded-2xl px-4 py-2">
            {currentSpec.description}
          </p>
        </div>
      </div>

      {/* Apple Dynamic Island State Selector Dock */}
      <div
        className="mt-4 inline-flex flex-wrap justify-center gap-1.5 rounded-2xl sm:rounded-full p-1.5 apple-glass max-w-full"
        role="tablist"
        aria-label="Inspect 3D voice FSM states"
      >
        {VOICE_MODES.map((mode) => {
          const active = mode.id === activeMode;
          return (
            <button
              key={mode.id}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => onModeChange(mode.id)}
              className={`px-3.5 py-2 rounded-xl sm:rounded-full text-xs sm:text-sm font-medium transition-colors cursor-pointer ${
                active
                  ? "bg-white text-slate-950 shadow-sm"
                  : "text-slate-300 hover:text-white hover:bg-white/10"
              }`}
            >
              {mode.label}
            </button>
          );
        })}
      </div>
    </div>
  );
}
