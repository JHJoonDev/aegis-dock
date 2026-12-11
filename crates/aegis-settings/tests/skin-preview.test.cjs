const { test } = require("node:test");
const assert = require("node:assert/strict");
const { effectiveSlices, segments, scene } = require("../ui/skin-preview.js");

test("original skin preview uses a clear neutral background and subtle rim", async () => {
  const stops = [];
  const context = {
    scale() {}, translate() {}, beginPath() {}, roundRect() {}, fill() {}, stroke() {}, fillText() {},
    createLinearGradient() { return { addColorStop(position, color) { stops.push([position, color]); } }; },
  };
  const canvas = { isConnected: true, clientWidth: 400, clientHeight: 100,
    dataset: {}, getContext() { return context; } };
  await require("../ui/skin-preview.js").render(canvas, {}, {});
  assert.deepEqual(stops, [[0, "rgba(255,255,255,.20)"], [1, "rgba(255,255,255,.08)"]]);
  assert.equal(context.strokeStyle, "rgba(255,255,255,.40)");
  assert.equal(canvas.dataset.rendered, "true");
});

test("nine-slice cuts include outside and preserve corner dimensions", () => {
  const cuts = effectiveSlices({
    slice: { left: 8, top: 8, right: 8, bottom: 8 },
    outside: { left: 20, top: 13, right: 23, bottom: 10 },
  });
  assert.deepEqual(cuts, { left: 28, top: 21, right: 31, bottom: 18 });
  const patches = segments(107, 104, 400, 99, cuts);
  assert.equal(patches.length, 9);
  assert.deepEqual(patches[0], [0, 0, 28, 21, 0, 0, 28, 21]);
  assert.deepEqual(patches[4], [28, 21, 48, 65, 28, 21, 341, 60]);
  assert.deepEqual(patches[8], [76, 86, 31, 18, 369, 81, 31, 18]);
});

test("target expands five icons by outside plus configured padding", () => {
  const layout = scene(
    { outside: { left: 20, top: 13, right: 23, bottom: 10 } },
    { icon_size: 64, spacing: 0, background_padding: 6 },
  );
  assert.deepEqual(layout, {
    size: 64,
    spacing: 0,
    iconX: 26,
    iconY: 19,
    width: 375,
    height: 99,
  });
});

test("tiny or malformed skins produce only positive bounded patches", () => {
  const patches = segments(9, 7, 5, 3, {
    left: 100,
    top: 100,
    right: 100,
    bottom: 100,
  });
  for (const [sx, sy, sw, sh, dx, dy, dw, dh] of patches) {
    assert.ok(sw > 0 && sh > 0 && dw > 0 && dh > 0);
    assert.ok(sx >= 0 && sy >= 0 && sx + sw <= 9 && sy + sh <= 7);
    assert.ok(dx >= 0 && dy >= 0 && dx + dw <= 5 && dy + dh <= 3);
  }
});

test("2x builtin themes use final source cuts and logical outside dimensions", () => {
  const skin = {
    slice: { left: 40, top: 36, right: 40, bottom: 36 },
    outside: { left: 10, top: 8, right: 10, bottom: 8 },
    asset_scale: 2,
    slice_includes_outside: true,
  };
  assert.deepEqual(effectiveSlices(skin), skin.slice);
  assert.deepEqual(
    segments(256, 128, 342, 84, skin.slice, 2)[0],
    [0, 0, 40, 36, 0, 0, 20, 18],
  );
  assert.equal(
    scene(skin, { icon_size: 64, background_padding: 6 }).width,
    342,
  );
  assert.equal(
    scene(skin, { icon_size: 64, background_padding: 6 }).height,
    84,
  );
});
