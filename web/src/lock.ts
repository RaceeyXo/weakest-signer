import {
  ACESFilmicToneMapping,
  CylinderGeometry,
  DirectionalLight,
  ExtrudeGeometry,
  Group,
  Mesh,
  MeshStandardMaterial,
  PerspectiveCamera,
  PMREMGenerator,
  Scene,
  Shape,
  SphereGeometry,
  TorusGeometry,
  WebGLRenderer,
} from 'three';
import { RoomEnvironment } from 'three/addons/environments/RoomEnvironment.js';

/**
 * What the lock shows. `rings` is the number of keys that have to be stolen;
 * `broken` rings mean "at most"; `sealed` means no key can.
 */
export type LockState =
  | { kind: 'rings'; rings: number; broken: boolean }
  | { kind: 'sealed' }
  | { kind: 'unknown' }
  | { kind: 'busy' };

const INNER = 0.78;
const OUTER = 1.95;
/** More rings than this stop being countable; the number beside the lock still says it exactly. */
const MAX_RINGS = 6;

/** A flat ring cut into `parts` arcs with a small gap after each. */
function ringGeometry(inner: number, outer: number, parts: number): ExtrudeGeometry {
  const gap = parts === 1 ? 0.2 : 0.13;
  const shapes = Array.from({ length: parts }, (_, i) => {
    const from = (i * 2 * Math.PI) / parts + gap / 2;
    const to = ((i + 1) * 2 * Math.PI) / parts - gap / 2;
    const s = new Shape();
    s.absarc(0, 0, outer, from, to, false);
    s.absarc(0, 0, inner, to, from, true);
    s.closePath();
    return s;
  });
  const g = new ExtrudeGeometry(shapes, { depth: 0.2, bevelEnabled: true, bevelSize: 0.02, bevelThickness: 0.02, bevelSegments: 3, curveSegments: Math.ceil(96 / parts) });
  g.translate(0, 0, -0.1);
  return g;
}

/** Draws the lock on `canvas`. Throws where WebGL is unavailable; the caller keeps its flat fallback. */
export function createLock(canvas: HTMLCanvasElement, calm: () => boolean): (state: LockState) => void {
  const renderer = new WebGLRenderer({ canvas, antialias: true, alpha: true });
  renderer.toneMapping = ACESFilmicToneMapping;
  const scene = new Scene();
  const pmrem = new PMREMGenerator(renderer);
  scene.environment = pmrem.fromScene(new RoomEnvironment(), 0.03).texture;
  scene.environmentIntensity = 0.55;
  const key = new DirectionalLight(0xffffff, 1.7);
  key.position.set(-3, 4, 5);
  scene.add(key);
  const camera = new PerspectiveCamera(30, 1, 0.1, 50);
  camera.position.z = 8.6;

  const metal = new MeshStandardMaterial({ color: 0xa3abb3, metalness: 0.95, roughness: 0.3 });
  const signal = new MeshStandardMaterial({ color: 0xff4a24, metalness: 0.25, roughness: 0.42 });
  const plain = new MeshStandardMaterial({ color: 0xe9ecef, metalness: 0.2, roughness: 0.45 });
  const seam = new MeshStandardMaterial({ color: 0x15181b, metalness: 0.4, roughness: 0.6 });

  const root = new Group();
  scene.add(root);
  let parts: { mesh: Mesh; x: number; y: number }[] = [];
  let busy = false;
  let started = 0;
  let frame = 0;
  let aim = { x: 0, y: 0 };
  const at = { x: 0, y: 0 };

  function draw(now: number): void {
    frame = 0;
    const t = calm() ? 1 : Math.min(1, (now - started) / 1100);
    const ease = 1 - (1 - t) ** 4;
    parts.forEach((p, i) => {
      const turn = busy && !calm() ? now / (900 + i * 260) : (1 - ease) * (1.5 + i * 0.5);
      p.mesh.rotation.set(p.x + turn, p.y + turn * 0.7, busy ? turn : 0);
    });
    root.scale.setScalar(0.9 + 0.1 * ease);
    at.x += (aim.x - at.x) * 0.1;
    at.y += (aim.y - at.y) * 0.1;
    root.rotation.set(at.y, at.x, 0);
    renderer.render(scene, camera);
    // Nothing moves by itself once a result has settled.
    if ((busy && !calm()) || t < 1 || Math.abs(aim.x - at.x) + Math.abs(aim.y - at.y) > 0.002) next();
  }
  const next = () => (frame ||= requestAnimationFrame(draw));

  new ResizeObserver(() => {
    const { clientWidth: w, clientHeight: hgt } = canvas;
    if (!w || !hgt) return;
    renderer.setPixelRatio(Math.min(devicePixelRatio, 2));
    renderer.setSize(w, hgt, false);
    camera.aspect = w / hgt;
    camera.updateProjectionMatrix();
    next();
  }).observe(canvas);

  addEventListener('pointermove', (e) => {
    if (e.pointerType !== 'mouse' || calm()) return;
    aim = { x: (e.clientX / innerWidth - 0.5) * 0.7, y: (e.clientY / innerHeight - 0.5) * 0.5 };
    next();
  });

  return (state) => {
    for (const p of parts) p.mesh.geometry.dispose();
    root.clear();
    parts = [];
    const add = (mesh: Mesh, x: number, y: number) => {
      root.add(mesh);
      parts.push({ mesh, x, y });
    };
    if (state.kind === 'sealed') {
      add(new Mesh(new SphereGeometry(1.62, 96, 64), metal), 0, 0);
      add(new Mesh(new TorusGeometry(1.62, 0.016, 12, 160), seam), 1.25, 0.35);
    } else {
      const rings = state.kind === 'rings' ? Math.min(state.rings, MAX_RINGS) : state.kind === 'busy' ? 3 : 0;
      const broken = state.kind === 'busy' || (state.kind === 'rings' && state.broken);
      const weak = state.kind === 'rings' && state.rings <= 1;
      const step = (OUTER - INNER) / Math.max(rings, 1);
      const width = Math.min(0.36, step * 0.52);
      for (let i = 0; i < rings; i++) {
        const outer = OUTER - i * step;
        add(new Mesh(ringGeometry(outer - width, outer, broken ? 8 : 1), metal), -0.85 + i * 0.24, 0.45 - i * 0.12);
      }
      // The token the rings guard: a coin, red when a single key opens it.
      const coin = new Mesh(new CylinderGeometry(0.56, 0.56, 0.16, 96).rotateX(Math.PI / 2), weak ? signal : plain);
      add(coin, -0.35, 0.5);
    }
    busy = state.kind === 'busy';
    started = performance.now();
    next();
  };
}
