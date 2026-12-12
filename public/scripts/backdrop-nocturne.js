/**
 * Nocturne Smoky Twilight Backdrop (WebGL)
 * Pure organic smoky amethyst/lavender mist + sparse distant starlight.
 * True physical scroll parallax: lags smoothly behind foreground scroll and stops
 * the exact instant scrolling stops (zero lerp coasting).
 * Supports multiple canvases across dark bands and honors prefers-reduced-motion.
 */
(function () {
  const prefersReduced = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  const VERT = `
    attribute vec2 aPos;
    varying vec2 vUv;
    void main() {
      vUv = aPos * 0.5 + 0.5;
      gl_Position = vec4(aPos, 0.0, 1.0);
    }
  `;

  const FRAG = `
    precision highp float;
    varying vec2 vUv;
    uniform vec2 uRes;
    uniform float uTime;
    uniform float uScroll;    // exact section scroll offset (zero coasting)
    uniform float uSeed;      // per-band variation so each dark band feels unique
    uniform float uIntensity;

    float hash(vec2 p) {
      return fract(sin(dot(p, vec2(127.1, 311.7))) * 43758.5453);
    }
    float noise(vec2 p) {
      vec2 i = floor(p);
      vec2 f = fract(p);
      vec2 u = f * f * (3.0 - 2.0 * f);
      return mix(
        mix(hash(i), hash(i + vec2(1.0, 0.0)), u.x),
        mix(hash(i + vec2(0.0, 1.0)), hash(i + vec2(1.0, 1.0)), u.x),
        u.y
      );
    }
    float fbm(vec2 p) {
      float v = 0.0;
      float a = 0.5;
      mat2 rot = mat2(0.8, 0.6, -0.6, 0.8);
      for (int i = 0; i < 5; i++) {
        v += a * noise(p);
        p = rot * p * 2.02;
        a *= 0.5;
      }
      return v;
    }

    void main() {
      vec2 aspect = vec2(uRes.x / max(1.0, uRes.y), 1.0);
      vec2 p = (vUv - 0.5) * aspect + vec2(uSeed * 3.7, uSeed * 1.9);
      float t = uTime * 0.12 * uIntensity;

      // Physical background parallax (GLSL vUv.y=0 at bottom, 1 at top):
      // As user scrolls down (uScroll increases), adding +uScroll shifts the smoky sky
      // downward relative to the rising section so it lags naturally behind foreground content.
      vec2 shiftFar  = vec2(0.0, uScroll * 0.22);
      vec2 shiftNear = vec2(0.0, uScroll * 0.42);

      // Deep obsidian-plum base (#110F16)
      vec3 base = vec3(0.067, 0.059, 0.086);

      // Far smoky twilight layer
      float farSmoke = fbm(p * 1.25 + shiftFar + vec2(t * 0.18, -t * 0.06));

      // Near domain-warped organic smoke plumes
      vec2 warp = vec2(
        fbm(p * 1.65 + shiftNear + vec2(t * 0.26, -t * 0.10)),
        fbm(p * 1.65 + shiftNear + vec2(4.1 - t * 0.20, 1.8 + t * 0.12))
      );
      float nearSmoke = fbm(p * 1.95 + warp * 0.95 + shiftNear * 1.15 + vec2(t * 0.16, 0.0));

      float veilFar  = smoothstep(0.28, 0.78, farSmoke);
      float veilNear = smoothstep(0.35, 0.82, nearSmoke);

      // Restrained soft amethyst & dusty lavender smoke palette
      float sideBias = smoothstep(-0.6, 0.75, (vUv.x - 0.5) * aspect.x);
      vec3 plumSmoke     = mix(vec3(0.145, 0.118, 0.200), vec3(0.225, 0.172, 0.295), sideBias);
      vec3 lavenderSmoke = vec3(0.345, 0.275, 0.440);

      vec3 col = mix(base, plumSmoke, veilFar * 0.70);
      col = mix(col, lavenderSmoke, veilNear * 0.24 * (0.45 + 0.55 * sideBias));

      // Sparse, fine distant starlight (scrolling slowly in far plane)
      vec2 starUv = (vUv * aspect + shiftFar * 0.6 + vec2(uSeed * 5.0, 0.0)) * 42.0;
      vec2 starGrid = floor(starUv);
      vec2 starLocal = fract(starUv) - 0.5;
      float r = hash(starGrid);
      if (r > 0.980) {
        float twinkle = 0.5 + 0.5 * sin(uTime * (0.65 + r * 1.8) * uIntensity + r * 40.0);
        float star = smoothstep(0.09, 0.012, length(starLocal)) * twinkle;
        col += vec3(0.90, 0.84, 0.97) * star * 0.65;
      }

      // Fine film grain to prevent gradient banding
      float grain = (hash(gl_FragCoord.xy + fract(uTime * 0.08)) - 0.5) * 0.015;
      col += grain;

      // Keep full smoky atmosphere all the way to the bottom edge (no black fade band)
      gl_FragColor = vec4(col, 1.0);
    }
  `;

  const instances = [];

  function initBackdrop(canvas, index) {
    const gl = canvas.getContext('webgl', { alpha: false, antialias: false });
    if (!gl) return;

    function compile(type, src) {
      const s = gl.createShader(type);
      gl.shaderSource(s, src);
      gl.compileShader(s);
      return gl.getShaderParameter(s, gl.COMPILE_STATUS) ? s : null;
    }

    const vs = compile(gl.VERTEX_SHADER, VERT);
    const fs = compile(gl.FRAGMENT_SHADER, FRAG);
    if (!vs || !fs) return;

    const prog = gl.createProgram();
    gl.attachShader(prog, vs);
    gl.attachShader(prog, fs);
    gl.linkProgram(prog);
    gl.useProgram(prog);

    const buf = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, buf);
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 1, -1, -1, 1, -1, 1, 1, -1, 1, 1]), gl.STATIC_DRAW);
    const loc = gl.getAttribLocation(prog, 'aPos');
    gl.enableVertexAttribArray(loc);
    gl.vertexAttribPointer(loc, 2, gl.FLOAT, false, 0, 0);

    const inst = {
      canvas,
      gl,
      prog,
      seed: parseFloat(canvas.dataset.seed) || (index * 1.7),
      uRes: gl.getUniformLocation(prog, 'uRes'),
      uTime: gl.getUniformLocation(prog, 'uTime'),
      uScroll: gl.getUniformLocation(prog, 'uScroll'),
      uSeed: gl.getUniformLocation(prog, 'uSeed'),
      uIntensity: gl.getUniformLocation(prog, 'uIntensity'),
    };

    function resize() {
      const dpr = Math.min(window.devicePixelRatio || 1, 1.5);
      canvas.width = Math.max(320, Math.round(canvas.clientWidth * dpr));
      canvas.height = Math.max(240, Math.round(canvas.clientHeight * dpr));
    }
    resize();
    window.addEventListener('resize', resize);
    instances.push(inst);
  }

  function loop(now) {
    const vh = window.innerHeight || 900;
    const t = now * 0.001;
    const intensity = prefersReduced ? 0.0 : 1.0;

    for (const inst of instances) {
      const r = inst.canvas.getBoundingClientRect();
      if (r.bottom < -80 || r.top > vh + 80) continue;

      // Exact synchronous scroll progress of this section (0 when top at top of viewport,
      // increases cleanly as you scroll down — stops instantaneously when scroll stops).
      const scrollProgress = -r.top / Math.max(1, vh);

      const gl = inst.gl;
      gl.viewport(0, 0, inst.canvas.width, inst.canvas.height);
      gl.useProgram(inst.prog);
      gl.uniform2f(inst.uRes, inst.canvas.width, inst.canvas.height);
      gl.uniform1f(inst.uTime, t);
      gl.uniform1f(inst.uScroll, prefersReduced ? 0.0 : scrollProgress);
      gl.uniform1f(inst.uSeed, inst.seed);
      gl.uniform1f(inst.uIntensity, intensity);
      gl.drawArrays(gl.TRIANGLES, 0, 6);
    }
    requestAnimationFrame(loop);
  }

  function boot() {
    document.querySelectorAll('canvas[data-nocturne-backdrop]').forEach(initBackdrop);
    if (instances.length) requestAnimationFrame(loop);
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();
})();
