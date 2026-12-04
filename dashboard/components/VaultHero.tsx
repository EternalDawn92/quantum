'use client';

import { useEffect, useRef } from 'react';
import * as THREE from 'three';

/**
 * The landing-page hero: a bank vault door rendered as ~70k points of light.
 *
 *   idle      the door assembles out of a quantum "fog", sways, its hub turns
 *   scanning  rings of light sweep outward from the hub, the hub spins faster
 *   broken    the scan found quantum-vulnerable crypto: the door cracks in two
 *   safe      the scan came back clean: the door settles in a cool green
 *
 * Model: "Bank Vault Door" by CommonSpence (CC BY 4.0), baked to
 * /vault-points.bin by marketing/assets/vault/sample_points.py.
 *
 * Performance rules (docs/3d-performance.md in deltasense-site): one render
 * loop guarded by `inFrame`, paused off-screen and in hidden tabs, pixel
 * ratio capped, fewer points on small or weak devices, a single still frame
 * when the visitor prefers reduced motion.
 */
export type VaultState = 'idle' | 'scanning' | 'broken' | 'safe';

const VERT = /* glsl */ `
  attribute vec3 aNormal;
  attribute float aTone;
  attribute float aSeed;
  uniform float uTime, uAssemble, uScan, uBreak, uSafe, uDial, uPixel, uSize;
  varying vec3 vColor;
  varying float vAlpha;

  vec3 hash3(float s) {
    return fract(sin(vec3(s * 127.1, s * 311.7, s * 74.7)) * 43758.5453) - 0.5;
  }
  vec3 palette(float t) {
    // indigo -> violet -> magenta -> amber -> teal
    vec3 a = vec3(0.24, 0.35, 1.0), b = vec3(0.55, 0.32, 1.0), c = vec3(1.0, 0.24, 0.5);
    vec3 d = vec3(1.0, 0.71, 0.15), e = vec3(0.0, 0.84, 0.78);
    t = clamp(t, 0.0, 1.0);
    if (t < 0.25) return mix(a, b, t / 0.25);
    if (t < 0.5) return mix(b, c, (t - 0.25) / 0.25);
    if (t < 0.75) return mix(c, d, (t - 0.5) / 0.25);
    return mix(d, e, (t - 0.75) / 0.25);
  }

  void main() {
    vec3 p = position;
    vec3 n = aNormal;
    float r = length(p.xy);

    // The hub (central wheel) turns.
    float hub = smoothstep(0.34, 0.27, r) * step(-0.02, p.z);
    float a = uDial * hub;
    mat2 rot = mat2(cos(a), sin(a), -sin(a), cos(a));
    p.xy = rot * p.xy;
    n.xy = rot * n.xy;

    // Fracture: a jagged line down the door; the halves part and shards fly.
    float xc = 0.10 * sin(p.y * 5.0 + 0.7) + 0.045 * sin(p.y * 16.0 + 2.0) + 0.02 * sin(p.y * 41.0);
    float d = p.x - xc;
    float side = d >= 0.0 ? 1.0 : -1.0;
    float near = exp(-abs(d) / 0.045);
    vec3 rnd = hash3(aSeed * 91.7);
    vec3 off = vec3(side * 0.16, side * 0.03, 0.04) * uBreak;
    off += (vec3(side * 0.55, 0.0, 0.45) + rnd * 1.1) * near * uBreak * (0.35 + aSeed);

    // Assemble out of a fog of points, centre first.
    float local = clamp(uAssemble * 1.7 - aSeed * 0.45 - r * 0.25, 0.0, 1.0);
    local = local * local * (3.0 - 2.0 * local);
    vec3 fog = normalize(rnd + 0.0001) * (1.4 + aSeed * 1.6);
    fog += vec3(sin(uTime * 0.3 + aSeed * 40.0), cos(uTime * 0.27 + aSeed * 30.0), 0.0) * 0.05;
    vec3 pos = mix(fog, p + off, local);

    vec4 mv = modelViewMatrix * vec4(pos, 1.0);
    gl_Position = projectionMatrix * mv;

    // Light the surface so the door reads as a solid object.
    vec3 N = normalize(normalMatrix * n);
    vec3 L = normalize(vec3(-0.5, 0.6, 0.75));
    float diff = max(dot(N, L), 0.0);
    float rim = pow(1.0 - abs(N.z), 2.0);
    float lit = 0.3 + 0.95 * diff + 0.8 * rim;
    lit *= mix(0.55, 1.15, aTone);

    // Colour drifts across the door.
    float field = 0.5 + 0.3 * sin(position.x * 2.4 + position.y * 0.9 + uTime * 0.08)
                      + 0.18 * sin(position.y * 3.1 - position.x * 1.4 + 1.7);
    vec3 col = palette(field);

    // Scanning: rings of light run outward from the hub.
    float wave = 0.0;
    for (int i = 0; i < 2; i++) {
      float front = fract(uTime * 0.42 + float(i) * 0.5) * 1.35;
      wave += exp(-pow((r - front) * 11.0, 2.0));
    }
    wave *= uScan;
    col = mix(col, vec3(0.75, 0.95, 1.0), clamp(wave, 0.0, 1.0) * 0.8);

    // Broken: the seam burns hot. Safe: everything cools to green.
    col = mix(col, vec3(1.0, 0.42, 0.3), near * uBreak * 0.8);
    col = mix(col, mix(vec3(0.05, 0.85, 0.6), vec3(0.4, 1.0, 0.85), aTone), uSafe * 0.85);

    vColor = col * lit * (1.0 + wave * 1.3 + near * uBreak * 1.2);
    vAlpha = mix(0.35, 0.95, local) * (0.75 + 0.25 * aTone);
    gl_PointSize = uSize * uPixel * (1.0 + near * uBreak * 1.4 + wave * 0.6) / -mv.z;
  }
`;

const FRAG = /* glsl */ `
  varying vec3 vColor;
  varying float vAlpha;
  void main() {
    vec2 c = gl_PointCoord - 0.5;
    float d = dot(c, c);
    if (d > 0.25) discard;
    float a = smoothstep(0.25, 0.0, d);
    gl_FragColor = vec4(vColor, a * vAlpha);
  }
`;

async function loadPoints(url: string, limit: number) {
  const buf = await (await fetch(url)).arrayBuffer();
  const total = new DataView(buf).getUint32(0, true);
  const n = Math.min(total, limit);
  const pos16 = new Int16Array(buf, 4, total * 3);
  const nrm8 = new Int8Array(buf, 4 + total * 6, total * 3);
  const tone8 = new Uint8Array(buf, 4 + total * 9, total);
  const pos = new Float32Array(n * 3);
  const nrm = new Float32Array(n * 3);
  const tone = new Float32Array(n);
  const seed = new Float32Array(n);
  for (let i = 0; i < n; i++) {
    for (let k = 0; k < 3; k++) {
      pos[i * 3 + k] = pos16[i * 3 + k] / 32767;
      nrm[i * 3 + k] = nrm8[i * 3 + k] / 127;
    }
    tone[i] = tone8[i] / 255;
    seed[i] = ((i * 2654435761) % 1000003) / 1000003;
  }
  return { pos, nrm, tone, seed, n };
}

export default function VaultHero({ state, flip = false, className = '' }: { state: VaultState; flip?: boolean; className?: string }) {
  const host = useRef<HTMLDivElement>(null);
  const stateRef = useRef<VaultState>(state);
  const kickRef = useRef<() => void>(() => {});
  // flip: right-to-left pages put the copy on the right, so the door goes left.
  const flipRef = useRef(flip);
  const layoutRef = useRef<() => void>(() => {});

  useEffect(() => {
    flipRef.current = flip;
    layoutRef.current();
    kickRef.current();
  }, [flip]);

  useEffect(() => {
    stateRef.current = state;
    kickRef.current();
  }, [state]);

  useEffect(() => {
    const el = host.current;
    if (!el) return;

    const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const small = window.innerWidth < 768;
    const weak = (navigator.hardwareConcurrency ?? 8) <= 4;
    const limit = small || weak ? 32000 : 70000;

    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({ antialias: false, alpha: true, powerPreference: 'high-performance' });
    } catch {
      return; // No WebGL: the hero still works as text and a scan box.
    }
    const pixel = Math.min(window.devicePixelRatio || 1, small ? 1.25 : 1.5);
    renderer.setPixelRatio(pixel);
    renderer.setClearColor(0x000000, 0);
    el.appendChild(renderer.domElement);
    renderer.domElement.style.cssText = 'display:block;width:100%;height:100%';

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(32, 1, 0.1, 50);
    camera.position.set(0, 0, 4.2);
    const group = new THREE.Group();
    scene.add(group);

    const uniforms = {
      uTime: { value: 0 },
      uAssemble: { value: reduced ? 1 : 0 },
      uScan: { value: 0 },
      uBreak: { value: 0 },
      uSafe: { value: 0 },
      uDial: { value: 0 },
      uPixel: { value: pixel },
      uSize: { value: small ? 10 : 9.5 },
    };
    const material = new THREE.ShaderMaterial({
      vertexShader: VERT,
      fragmentShader: FRAG,
      uniforms,
      transparent: true,
      depthWrite: false,
      blending: THREE.AdditiveBlending,
    });
    const geometry = new THREE.BufferGeometry();
    let points: THREE.Points | null = null;

    // Loop state (declared before anything can call kick()).
    let raf = 0;
    let inFrame = false;
    let visible = true;
    let disposed = false;
    let last = performance.now();
    let sway = 0;
    const mouse = { x: 0, y: 0, tx: 0, ty: 0 };

    function layout() {
      const w = el!.clientWidth;
      const h = el!.clientHeight;
      if (!w || !h) return;
      renderer.setSize(w, h, false);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      // Wide screens: the door sits in the right half, beside the copy.
      const halfW = Math.tan((camera.fov * Math.PI) / 360) * camera.position.z * camera.aspect;
      const wide = camera.aspect > 1.15;
      const side = flipRef.current ? -1 : 1;
      group.position.set(wide ? side * halfW * 0.5 : 0, wide ? 0.02 : 0.42, 0);
      const scale = wide ? Math.min(0.8, halfW * 0.4) : Math.min(0.85, halfW * 0.82);
      group.scale.setScalar(scale);
    }

    const ease = (cur: number, target: number, rate: number, dt: number) => cur + (target - cur) * (1 - Math.exp(-rate * dt));

    function frame(now: number) {
      raf = 0;
      if (disposed || !visible) return;
      inFrame = true;
      const dt = Math.min((now - last) / 1000, 0.05);
      last = now;
      const s = stateRef.current;
      const u = uniforms;

      u.uTime.value += dt;
      u.uAssemble.value = Math.min(1, u.uAssemble.value + dt / 2.6);
      u.uScan.value = ease(u.uScan.value, s === 'scanning' ? 1 : 0, 3, dt);
      u.uBreak.value = ease(u.uBreak.value, s === 'broken' ? 1 : 0, s === 'broken' ? 2.2 : 3, dt);
      u.uSafe.value = ease(u.uSafe.value, s === 'safe' ? 1 : 0, 2.5, dt);
      u.uDial.value += dt * (s === 'scanning' ? 2.4 : 0.18);

      sway += dt;
      mouse.x = ease(mouse.x, mouse.tx, 2.5, dt);
      mouse.y = ease(mouse.y, mouse.ty, 2.5, dt);
      group.rotation.y = (flipRef.current ? 0.38 : -0.38) + Math.sin(sway * 0.22) * 0.16 + mouse.x * 0.22;
      group.rotation.x = 0.06 + Math.sin(sway * 0.17) * 0.05 - mouse.y * 0.12;

      renderer.render(scene, camera);
      inFrame = false;
      if (!reduced) raf = requestAnimationFrame(frame);
    }

    function kick() {
      if (!raf && !inFrame && visible && !disposed && points) {
        last = performance.now();
        raf = requestAnimationFrame(frame);
      }
    }
    kickRef.current = () => {
      if (reduced) {
        // Jump straight to the end state and draw one still frame.
        const s = stateRef.current;
        uniforms.uScan.value = s === 'scanning' ? 0.6 : 0;
        uniforms.uBreak.value = s === 'broken' ? 1 : 0;
        uniforms.uSafe.value = s === 'safe' ? 1 : 0;
      }
      kick();
    };

    layoutRef.current = layout;
    const ro = new ResizeObserver(() => { layout(); if (reduced) kick(); });
    ro.observe(el);
    const io = new IntersectionObserver(([e]) => {
      visible = e.isIntersecting && !document.hidden;
      if (visible) kick();
    });
    io.observe(el);
    const onVis = () => { visible = !document.hidden; if (visible) kick(); };
    document.addEventListener('visibilitychange', onVis);
    const onMove = (e: PointerEvent) => {
      mouse.tx = (e.clientX / window.innerWidth) * 2 - 1;
      mouse.ty = (e.clientY / window.innerHeight) * 2 - 1;
    };
    if (!reduced) window.addEventListener('pointermove', onMove, { passive: true });

    layout();
    loadPoints('/vault-points.bin', limit)
      .then(({ pos, nrm, tone, seed }) => {
        if (disposed) return;
        geometry.setAttribute('position', new THREE.BufferAttribute(pos, 3));
        geometry.setAttribute('aNormal', new THREE.BufferAttribute(nrm, 3));
        geometry.setAttribute('aTone', new THREE.BufferAttribute(tone, 1));
        geometry.setAttribute('aSeed', new THREE.BufferAttribute(seed, 1));
        points = new THREE.Points(geometry, material);
        points.frustumCulled = false;
        group.add(points);
        el.dataset.ready = '1';
        kickRef.current();
      })
      .catch(() => { /* Decorative: the page works without it. */ });

    return () => {
      disposed = true;
      if (raf) cancelAnimationFrame(raf);
      ro.disconnect();
      io.disconnect();
      document.removeEventListener('visibilitychange', onVis);
      window.removeEventListener('pointermove', onMove);
      geometry.dispose();
      material.dispose();
      renderer.dispose();
      renderer.domElement.remove();
    };
  }, []);

  return <div ref={host} aria-hidden="true" className={className} />;
}
