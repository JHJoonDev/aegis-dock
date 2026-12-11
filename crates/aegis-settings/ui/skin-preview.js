/* Original miniature dock renderer. Skin assets are read from the user's install. */
(function (root) {
  "use strict";
  const edges = ["left", "top", "right", "bottom"];
  const imageCache = new Map();

  function effectiveSlices(skin) {
    return Object.fromEntries(
      edges.map((edge) => [
        edge,
        Math.max(0, Number(skin.slice?.[edge] ?? 0)) +
          (skin.slice_includes_outside
            ? 0
            : Math.max(0, Number(skin.outside?.[edge] ?? 0))),
      ]),
    );
  }

  function axis(length, before, after) {
    const half = Math.floor(length / 2);
    return [
      0,
      Math.min(half, Math.max(0, before)),
      length - Math.min(half, Math.max(0, after)),
      length,
    ];
  }

  // Matches the dock's nine-patch geometry: fixed corners and stretched edges/center.
  function segments(
    sourceWidth,
    sourceHeight,
    width,
    height,
    cuts,
    assetScale = 1,
  ) {
    const sx = axis(sourceWidth, cuts.left, cuts.right);
    const sy = axis(sourceHeight, cuts.top, cuts.bottom);
    const dx = axis(
      width,
      sx[1] / assetScale,
      (sourceWidth - sx[2]) / assetScale,
    );
    const dy = axis(
      height,
      sy[1] / assetScale,
      (sourceHeight - sy[2]) / assetScale,
    );
    const result = [];
    for (let row = 0; row < 3; row++)
      for (let col = 0; col < 3; col++) {
        const patch = [
          sx[col],
          sy[row],
          sx[col + 1] - sx[col],
          sy[row + 1] - sy[row],
          dx[col],
          dy[row],
          dx[col + 1] - dx[col],
          dy[row + 1] - dy[row],
        ];
        if ([patch[2], patch[3], patch[6], patch[7]].every((size) => size > 0))
          result.push(patch);
      }
    return result;
  }

  function scene(skin, appearance) {
    const size = Math.max(16, Number(appearance.icon_size ?? 48));
    const spacing = Math.max(0, Number(appearance.spacing ?? 0));
    const padding = Math.max(0, Number(appearance.background_padding ?? 6));
    const outside = Object.fromEntries(
      edges.map((edge) => [
        edge,
        Math.max(0, Number(skin.outside?.[edge] ?? 0)) /
          (skin.asset_scale || 1),
      ]),
    );
    const iconWidth = size * 5 + spacing * 4;
    return {
      size,
      spacing,
      iconX: outside.left + padding,
      iconY: outside.top + padding,
      width: iconWidth + 2 * padding + outside.left + outside.right,
      height: size + 2 * padding + outside.top + outside.bottom,
    };
  }

  function loadImage(source) {
    if (!source) return Promise.resolve(null);
    if (!imageCache.has(source))
      imageCache.set(
        source,
        new Promise((resolve) => {
          const image = new Image();
          image.onload = () => resolve(image);
          image.onerror = () => resolve(null);
          image.src = source;
        }),
      );
    return imageCache.get(source);
  }

  async function render(canvas, skin, appearance) {
    const image = await loadImage(skin.thumbnail);
    if (!canvas.isConnected) return;
    const width = canvas.clientWidth,
      height = canvas.clientHeight;
    if (width <= 12 || height <= 12) return;
    const ratio = root.devicePixelRatio || 1;
    canvas.width = Math.round(width * ratio);
    canvas.height = Math.round(height * ratio);
    const ctx = canvas.getContext("2d");
    ctx.scale(ratio, ratio);
    const layout = scene(skin, appearance);
    const scale = Math.min(
      (width - 12) / layout.width,
      (height - 12) / layout.height,
      1,
    );
    ctx.translate(
      (width - layout.width * scale) / 2,
      (height - layout.height * scale) / 2,
    );
    ctx.scale(scale, scale);
    ctx.imageSmoothingEnabled = true;
    ctx.imageSmoothingQuality = "high";
    ctx.globalAlpha = appearance.background_opacity ?? 1;
    if (image) {
      for (const patch of segments(
        image.naturalWidth,
        image.naturalHeight,
        layout.width,
        layout.height,
        effectiveSlices(skin),
        skin.asset_scale || 1,
      )) {
        ctx.drawImage(image, ...patch);
      }
    } else {
      const gradient = ctx.createLinearGradient(0, 0, 0, layout.height);
      gradient.addColorStop(0, "rgba(255,255,255,.20)");
      gradient.addColorStop(1, "rgba(255,255,255,.08)");
      ctx.fillStyle = gradient;
      ctx.strokeStyle = "rgba(255,255,255,.40)";
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.roundRect(0.5, 0.5, layout.width - 1, layout.height - 1, 9);
      ctx.fill();
      ctx.stroke();
    }
    const colors = ["#4c86ec", "#8e73de", "#ebad4d", "#5caf9b", "#e47894"];
    const glyphs = ["▦", "◇", "▰", "⌘", "♪"];
    ctx.globalAlpha = appearance.opacity ?? 1;
    for (let index = 0; index < 5; index++) {
      const inset = Math.max(2, layout.size * 0.08),
        tile = layout.size - inset * 2;
      const x = layout.iconX + index * (layout.size + layout.spacing) + inset,
        y = layout.iconY + inset;
      ctx.fillStyle = colors[index];
      ctx.beginPath();
      ctx.roundRect(x, y, tile, tile, tile * 0.22);
      ctx.fill();
      ctx.fillStyle = "white";
      ctx.font = `${tile * 0.57}px "Segoe UI",sans-serif`;
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText(glyphs[index], x + tile / 2, y + tile / 2 + 0.5);
    }
    canvas.dataset.rendered = "true";
  }

  const api = { effectiveSlices, segments, scene, render };
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.AegisSkinPreview = api;
})(typeof window === "object" ? window : globalThis);
