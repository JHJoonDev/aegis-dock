use aegis_core::config::Edge;
use tiny_skia::{
    Color, GradientStop, LinearGradient, Paint, PathBuilder, Pixmap, Point, Rect, SpreadMode,
    Transform,
};

/// Original procedural artwork, using the observed 8x5 logical-pixel edge footprint.
pub fn draw(pix: &mut Pixmap, icon: Rect, base: f32, edge: Edge, scale: f32) -> Rect {
    let (width, height) = if matches!(edge, Edge::Bottom | Edge::Top) {
        (8.0 * scale, 5.0 * scale)
    } else {
        (5.0 * scale, 8.0 * scale)
    };
    let (x, y) = match edge {
        Edge::Bottom => (icon.x() + icon.width() / 2.0 - width / 2.0, base + scale),
        Edge::Top => (
            icon.x() + icon.width() / 2.0 - width / 2.0,
            base - height - scale,
        ),
        Edge::Left => (
            base - width - scale,
            icon.y() + icon.height() / 2.0 - height / 2.0,
        ),
        Edge::Right => (base + scale, icon.y() + icon.height() / 2.0 - height / 2.0),
    };
    let rect = Rect::from_xywh(x, y, width, height).unwrap();
    let points = match edge {
        Edge::Bottom => [
            (x + width / 2.0, y),
            (x + width, y + height),
            (x, y + height),
        ],
        Edge::Top => [(x + width / 2.0, y + height), (x, y), (x + width, y)],
        Edge::Left => [(x + width, y + height / 2.0), (x, y + height), (x, y)],
        Edge::Right => [
            (x, y + height / 2.0),
            (x + width, y),
            (x + width, y + height),
        ],
    };
    let mut path = PathBuilder::new();
    path.move_to(points[0].0, points[0].1);
    path.line_to(points[1].0, points[1].1);
    path.line_to(points[2].0, points[2].1);
    path.close();
    let paint = Paint {
        shader: LinearGradient::new(
            Point::from_xy(points[0].0, points[0].1),
            Point::from_xy(
                (points[1].0 + points[2].0) / 2.0,
                (points[1].1 + points[2].1) / 2.0,
            ),
            vec![
                GradientStop::new(0.0, Color::from_rgba8(247, 253, 255, 255)),
                GradientStop::new(1.0, Color::from_rgba8(112, 185, 222, 255)),
            ],
            SpreadMode::Pad,
            Transform::identity(),
        )
        .unwrap(),
        ..Default::default()
    };
    pix.fill_path(
        &path.finish().unwrap(),
        &paint,
        tiny_skia::FillRule::Winding,
        Transform::identity(),
        None,
    );
    rect
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn own_artwork_keeps_edge_footprint_and_axis_center_at_each_dpi() {
        for scale in [1.0, 1.25, 2.0] {
            for edge in [Edge::Bottom, Edge::Top, Edge::Left, Edge::Right] {
                let mut pix = Pixmap::new(400, 400).unwrap();
                let icon = Rect::from_xywh(120.0, 120.0, 80.0, 80.0).unwrap();
                let rect = draw(&mut pix, icon, 200.0, edge, scale);
                if matches!(edge, Edge::Bottom | Edge::Top) {
                    assert_eq!(rect.width(), 8.0 * scale);
                    assert_eq!(rect.height(), 5.0 * scale);
                    assert_eq!(rect.x() + rect.width() / 2.0, 160.0);
                } else {
                    assert_eq!(rect.width(), 5.0 * scale);
                    assert_eq!(rect.height(), 8.0 * scale);
                    assert_eq!(rect.y() + rect.height() / 2.0, 160.0);
                }
                assert!(pix.pixels().iter().any(|pixel| pixel.alpha() > 128));
            }
        }
    }
}
