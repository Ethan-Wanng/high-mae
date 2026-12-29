use crate::models::NetworkPreset;
use crate::tray::{
    ICON_DIRECT_DARK, ICON_DIRECT_LIGHT, ICON_PROXY, ICON_PROXY_TUN, ICON_TUN,
};
use egui::{
    epaint::{Mesh, Vertex},
    Align, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Layout, Pos2,
    Rect, Response, Sense, Stroke, StrokeKind, TextureHandle, TextureOptions, Ui, Vec2,
};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub is_dark: bool,
    pub bg_base: Color32,
    pub surface: Color32,
    pub surface_elevated: Color32,
    pub glass_fill: Color32,
    pub glass_hover: Color32,
    pub glass_active: Color32,
    pub border: Color32,
    pub border_strong: Color32,
    pub specular: Color32,
    pub text: Color32,
    pub text_muted: Color32,
    pub accent: Color32,
    pub accent_soft: Color32,
    pub accent_border: Color32,
    pub aurora_a: Color32,
    pub aurora_b: Color32,
    pub aurora_c: Color32,
    pub ok: Color32,
    pub warn: Color32,
    pub err: Color32,
}

impl Palette {
    pub fn build(is_dark: bool, preset: NetworkPreset) -> Self {
        let (accent, aurora_a, aurora_b, aurora_c) = match (is_dark, preset) {
            (true, NetworkPreset::Direct) => (
                Color32::from_rgb(148, 163, 184),
                Color32::from_rgba_unmultiplied(100, 116, 139, 52),
                Color32::from_rgba_unmultiplied(59, 130, 246, 26),
                Color32::from_rgba_unmultiplied(71, 85, 105, 42),
            ),
            (true, NetworkPreset::Proxy) => (
                Color32::from_rgb(56, 189, 248),
                Color32::from_rgba_unmultiplied(14, 165, 233, 66),
                Color32::from_rgba_unmultiplied(56, 189, 248, 44),
                Color32::from_rgba_unmultiplied(99, 102, 241, 38),
            ),
            (true, NetworkPreset::Tun) => (
                Color32::from_rgb(251, 191, 36),
                Color32::from_rgba_unmultiplied(245, 158, 11, 62),
                Color32::from_rgba_unmultiplied(234, 88, 12, 42),
                Color32::from_rgba_unmultiplied(251, 191, 36, 34),
            ),
            (true, NetworkPreset::ProxyTun) => (
                Color32::from_rgb(167, 139, 250),
                Color32::from_rgba_unmultiplied(139, 92, 246, 68),
                Color32::from_rgba_unmultiplied(56, 189, 248, 44),
                Color32::from_rgba_unmultiplied(192, 132, 252, 38),
            ),
            (false, NetworkPreset::Direct) => (
                Color32::from_rgb(71, 85, 105),
                Color32::from_rgba_unmultiplied(148, 163, 184, 34),
                Color32::from_rgba_unmultiplied(203, 213, 225, 36),
                Color32::from_rgba_unmultiplied(100, 116, 139, 20),
            ),
            (false, NetworkPreset::Proxy) => (
                Color32::from_rgb(2, 132, 199),
                Color32::from_rgba_unmultiplied(56, 189, 248, 42),
                Color32::from_rgba_unmultiplied(14, 165, 233, 28),
                Color32::from_rgba_unmultiplied(129, 140, 248, 22),
            ),
            (false, NetworkPreset::Tun) => (
                Color32::from_rgb(217, 119, 6),
                Color32::from_rgba_unmultiplied(251, 191, 36, 46),
                Color32::from_rgba_unmultiplied(245, 158, 11, 30),
                Color32::from_rgba_unmultiplied(253, 186, 116, 28),
            ),
            (false, NetworkPreset::ProxyTun) => (
                Color32::from_rgb(124, 58, 237),
                Color32::from_rgba_unmultiplied(167, 139, 250, 44),
                Color32::from_rgba_unmultiplied(56, 189, 248, 26),
                Color32::from_rgba_unmultiplied(196, 181, 253, 30),
            ),
        };

        let accent_soft = Color32::from_rgba_unmultiplied(
            accent.r(),
            accent.g(),
            accent.b(),
            if is_dark { 36 } else { 28 },
        );
        let accent_border = Color32::from_rgba_unmultiplied(
            accent.r(),
            accent.g(),
            accent.b(),
            if is_dark { 130 } else { 115 },
        );

        if is_dark {
            Self {
                is_dark,
                bg_base: Color32::from_rgb(8, 11, 18),
                surface: Color32::from_rgba_unmultiplied(18, 24, 38, 178),
                surface_elevated: Color32::from_rgba_unmultiplied(22, 29, 46, 232),
                glass_fill: Color32::from_rgba_unmultiplied(255, 255, 255, 11),
                glass_hover: Color32::from_rgba_unmultiplied(255, 255, 255, 22),
                glass_active: Color32::from_rgba_unmultiplied(255, 255, 255, 34),
                border: Color32::from_rgba_unmultiplied(255, 255, 255, 24),
                border_strong: Color32::from_rgba_unmultiplied(255, 255, 255, 48),
                specular: Color32::from_rgba_unmultiplied(255, 255, 255, 52),
                text: Color32::from_rgb(241, 245, 249),
                text_muted: Color32::from_rgb(148, 163, 184),
                accent,
                accent_soft,
                accent_border,
                aurora_a,
                aurora_b,
                aurora_c,
                ok: Color32::from_rgb(52, 211, 153),
                warn: Color32::from_rgb(251, 191, 36),
                err: Color32::from_rgb(248, 113, 113),
            }
        } else {
            Self {
                is_dark,
                bg_base: Color32::from_rgb(243, 246, 251),
                surface: Color32::from_rgba_unmultiplied(255, 255, 255, 224),
                surface_elevated: Color32::from_rgba_unmultiplied(255, 255, 255, 244),
                glass_fill: Color32::from_rgba_unmultiplied(255, 255, 255, 175),
                glass_hover: Color32::from_rgba_unmultiplied(255, 255, 255, 220),
                glass_active: Color32::from_rgba_unmultiplied(255, 255, 255, 248),
                border: Color32::from_rgba_unmultiplied(15, 23, 42, 22),
                border_strong: Color32::from_rgba_unmultiplied(15, 23, 42, 44),
                specular: Color32::from_rgba_unmultiplied(255, 255, 255, 215),
                text: Color32::from_rgb(15, 23, 42),
                text_muted: Color32::from_rgb(100, 116, 139),
                accent,
                accent_soft,
                accent_border,
                aurora_a,
                aurora_b,
                aurora_c,
                ok: Color32::from_rgb(16, 185, 129),
                warn: Color32::from_rgb(217, 119, 6),
                err: Color32::from_rgb(220, 38, 38),
            }
        }
    }
}

pub fn install_system_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    let candidates: &[(&str, &str)] = if cfg!(windows) {
        &[
            ("msyh", r"C:\Windows\Fonts\msyh.ttc"),
            ("msyh_fallback", r"C:\Windows\Fonts\msyh.ttf"),
            ("simhei", r"C:\Windows\Fonts\simhei.ttf"),
            ("seguisym", r"C:\Windows\Fonts\seguisym.ttf"),
        ]
    } else {
        &[
            ("noto_cjk", "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc"),
            ("noto_sans", "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc"),
            ("wqy", "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc"),
        ]
    };

    let mut installed_cjk = false;
    for (name, path) in candidates {
        if *name != "seguisym" && installed_cjk {
            continue;
        }
        if *name == "seguisym" {
            // Standard symbols (↓ ↑ × ✓ · ->) are already covered by msyh + egui default fonts.
            continue;
        }
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert((*name).to_string(), FontData::from_owned(bytes).into());
            installed_cjk = true;
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .insert(0, (*name).to_string());
            fonts
                .families
                .entry(FontFamily::Monospace)
                .or_default()
                .push((*name).to_string());
        }
    }

    ctx.set_fonts(fonts);
}

pub fn apply_egui_visuals(ctx: &egui::Context, pal: &Palette) {
    let mut visuals = if pal.is_dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };

    visuals.panel_fill = Color32::TRANSPARENT;
    visuals.window_fill = pal.surface_elevated;
    visuals.window_stroke = Stroke::new(1.0_f32, pal.border_strong);
    visuals.window_corner_radius = CornerRadius::same(16);
    visuals.faint_bg_color = pal.glass_fill;
    visuals.extreme_bg_color = if pal.is_dark {
        Color32::from_rgba_unmultiplied(15, 21, 35, 185)
    } else {
        Color32::from_rgba_unmultiplied(255, 255, 255, 215)
    };
    visuals.override_text_color = Some(pal.text);
    visuals.selection.bg_fill = pal.accent_soft;
    visuals.selection.stroke = Stroke::new(1.0_f32, pal.accent);

    visuals.widgets.noninteractive.bg_fill = pal.surface;
    visuals.widgets.noninteractive.weak_bg_fill = pal.glass_fill;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, pal.border);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, pal.text);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(10);

    visuals.widgets.inactive.bg_fill = pal.glass_fill;
    visuals.widgets.inactive.weak_bg_fill = pal.glass_fill;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, pal.border);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, pal.text);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(10);

    visuals.widgets.hovered.bg_fill = pal.glass_hover;
    visuals.widgets.hovered.weak_bg_fill = pal.glass_hover;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, pal.border_strong);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, pal.text);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(10);

    visuals.widgets.active.bg_fill = pal.accent_soft;
    visuals.widgets.active.weak_bg_fill = pal.accent_soft;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, pal.accent_border);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, pal.text);
    visuals.widgets.active.corner_radius = CornerRadius::same(10);

    let mut style = (*ctx.style()).clone();
    style.visuals = visuals;
    style.spacing.item_spacing = Vec2::new(8.0, 8.0);
    style.spacing.button_padding = Vec2::new(11.0, 6.0);
    style.spacing.interact_size.y = 28.0;
    style.spacing.scroll.floating = true;
    style.spacing.scroll.bar_width = 5.0;
    style.animation_time = 0.16;
    ctx.set_style(style);
}

pub struct ModeIcons {
    pub direct_dark: TextureHandle,
    pub direct_light: TextureHandle,
    pub proxy: TextureHandle,
    pub tun: TextureHandle,
    pub proxy_tun: TextureHandle,
}

impl ModeIcons {
    pub fn load(ctx: &egui::Context) -> Self {
        Self {
            direct_dark: load_png_texture(ctx, "icon_direct_dark", ICON_DIRECT_DARK),
            direct_light: load_png_texture(ctx, "icon_direct_light", ICON_DIRECT_LIGHT),
            proxy: load_png_texture(ctx, "icon_proxy", ICON_PROXY),
            tun: load_png_texture(ctx, "icon_tun", ICON_TUN),
            proxy_tun: load_png_texture(ctx, "icon_proxy_tun", ICON_PROXY_TUN),
        }
    }

    pub fn for_mode(&self, preset: NetworkPreset, is_dark: bool) -> &TextureHandle {
        match preset {
            NetworkPreset::ProxyTun => &self.proxy_tun,
            NetworkPreset::Proxy => &self.proxy,
            NetworkPreset::Tun => &self.tun,
            NetworkPreset::Direct => {
                if is_dark {
                    &self.direct_dark
                } else {
                    &self.direct_light
                }
            }
        }
    }
}

fn load_png_texture(ctx: &egui::Context, name: &str, bytes: &[u8]) -> TextureHandle {
    let img = image::load_from_memory(bytes)
        .expect("embedded icon png")
        .into_rgba8();
    let size = [img.width() as usize, img.height() as usize];
    let color = egui::ColorImage::from_rgba_unmultiplied(size, &img.into_raw());
    ctx.load_texture(name, color, TextureOptions::LINEAR)
}

/// GPU-accelerated Aurora Mesh backdrop with 3 slow-drifting low-saturation radial gradient orbs.
pub fn paint_aurora_backdrop(ctx: &egui::Context, rect: Rect, pal: &Palette) {
    let painter = ctx.layer_painter(egui::LayerId::background());
    painter.rect_filled(rect, 0.0, pal.bg_base);

    let t = ctx.input(|i| i.time) as f32;
    let w = rect.width();
    let h = rect.height();

    let c1 = Pos2::new(
        rect.left() + w * (0.20 + 0.06 * (t * 0.14).sin()),
        rect.top() + h * (0.16 + 0.05 * (t * 0.11).cos()),
    );
    let c2 = Pos2::new(
        rect.left() + w * (0.82 + 0.05 * (t * 0.12 + 1.4).cos()),
        rect.top() + h * (0.22 + 0.06 * (t * 0.09 + 0.8).sin()),
    );
    let c3 = Pos2::new(
        rect.left() + w * (0.50 + 0.07 * (t * 0.10 + 2.6).sin()),
        rect.top() + h * (0.86 + 0.05 * (t * 0.13 + 1.1).cos()),
    );

    let r_base = w.max(h) * 0.48;
    paint_radial_orb(&painter, c1, r_base, pal.aurora_a);
    paint_radial_orb(&painter, c2, r_base * 0.90, pal.aurora_b);
    paint_radial_orb(&painter, c3, r_base * 0.95, pal.aurora_c);
}

fn paint_radial_orb(painter: &egui::Painter, center: Pos2, radius: f32, color: Color32) {
    if color.a() == 0 || radius <= 1.0 {
        return;
    }
    let segments = 28usize;
    let mut mesh = Mesh::default();
    mesh.vertices.push(Vertex {
        pos: center,
        uv: egui::epaint::WHITE_UV,
        color,
    });
    let edge = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 0);
    for i in 0..=segments {
        let ang = (i as f32 / segments as f32) * std::f32::consts::TAU;
        mesh.vertices.push(Vertex {
            pos: Pos2::new(center.x + radius * ang.cos(), center.y + radius * ang.sin()),
            uv: egui::epaint::WHITE_UV,
            color: edge,
        });
    }
    for i in 1..=segments {
        mesh.indices.push(0);
        mesh.indices.push(i as u32);
        mesh.indices.push((i + 1) as u32);
    }
    painter.add(egui::Shape::mesh(mesh));
}

/// Top 1px liquid-glass specular rim along the upper edge of controls/surfaces.
pub fn paint_top_specular(painter: &egui::Painter, rect: Rect, radius: f32, pal: &Palette) {
    let inset = radius.min(rect.width() * 0.25);
    let y = rect.top() + 0.75;
    painter.line_segment(
        [Pos2::new(rect.left() + inset, y), Pos2::new(rect.right() - inset, y)],
        Stroke::new(1.0_f32, pal.specular),
    );
}

/// Spotlight card: renders a clean frosted surface whose border & radial inner tint react to cursor proximity.
pub fn spotlight_card<R>(
    ui: &mut Ui,
    pal: &Palette,
    selected: bool,
    rounding: u8,
    padding: Vec2,
    add_contents: impl FnOnce(&mut Ui) -> R,
) -> (Response, R) {
    let pointer = ui.ctx().input(|i| i.pointer.hover_pos());
    let bg = if selected {
        pal.accent_soft
    } else {
        pal.surface
    };
    let base_border = if selected {
        pal.accent_border
    } else {
        pal.border
    };

    let frame = egui::Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, base_border))
        .corner_radius(CornerRadius::same(rounding))
        .inner_margin(egui::Margin::symmetric(padding.x as i8, padding.y as i8));

    let prepared = frame.show(ui, add_contents);
    let rect = prepared.response.rect;
    let painter = ui.painter();

    paint_top_specular(painter, rect, rounding as f32, pal);

    if let Some(pos) = pointer {
        let clamped = Pos2::new(
            pos.x.clamp(rect.left(), rect.right()),
            pos.y.clamp(rect.top(), rect.bottom()),
        );
        let dist = pos.distance(clamped);
        let reach = 140.0;
        if dist < reach {
            let intensity = (1.0 - dist / reach).powi(2);
            let glow = Color32::from_rgba_unmultiplied(
                pal.accent.r(),
                pal.accent.g(),
                pal.accent.b(),
                (intensity * if pal.is_dark { 85.0 } else { 70.0 }) as u8,
            );
            painter.rect_stroke(
                rect,
                CornerRadius::same(rounding),
                Stroke::new(1.0_f32, glow),
                StrokeKind::Inside,
            );
            if rect.contains(pos) {
                let spot_alpha = (intensity * if pal.is_dark { 22.0 } else { 16.0 }) as u8;
                let spot = Color32::from_rgba_unmultiplied(
                    pal.accent.r(),
                    pal.accent.g(),
                    pal.accent.b(),
                    spot_alpha,
                );
                let clipped = painter.with_clip_rect(rect);
                paint_radial_orb(&clipped, pos, 115.0, spot);
            }
        }
    }

    (prepared.response, prepared.inner)
}

/// Shared-layout animated liquid-glass segmented tab bar (sliding translucent pill lens).
pub fn glass_segmented_tabs<T: Copy + PartialEq>(
    ui: &mut Ui,
    id_salt: &str,
    pal: &Palette,
    current: T,
    items: &[(T, &str)],
    height: f32,
) -> Option<T> {
    let mut clicked = None;
    let id = ui.make_persistent_id(id_salt);
    let active_idx = items.iter().position(|(v, _)| *v == current).unwrap_or(0);

    let frame = egui::Frame::new()
        .fill(pal.glass_fill)
        .stroke(Stroke::new(1.0_f32, pal.border))
        .corner_radius(CornerRadius::same((height * 0.5) as u8))
        .inner_margin(egui::Margin::same(3));

    let resp = frame.show(ui, |ui| {
        let count = items.len();
        let mut rects: Vec<Rect> = Vec::with_capacity(count);
        let font = FontId::proportional(13.0);

        let item_widths: Vec<f32> = items
            .iter()
            .map(|(_, label)| {
                let galley = ui.painter().layout_no_wrap(
                    (*label).to_string(),
                    font.clone(),
                    pal.text,
                );
                (galley.size().x + 22.0).max(52.0)
            })
            .collect();

        let total_w: f32 = item_widths.iter().sum::<f32>() + (count.saturating_sub(1) as f32) * 2.0;
        let inner_h = height - 6.0;
        let (full_rect, _) = ui.allocate_exact_size(Vec2::new(total_w, inner_h), Sense::hover());

        let mut x = full_rect.left();
        for w in &item_widths {
            rects.push(Rect::from_min_size(Pos2::new(x, full_rect.top()), Vec2::new(*w, inner_h)));
            x += *w + 2.0;
        }

        if let Some(target_rect) = rects.get(active_idx) {
            let anim_left = ui.ctx().animate_value_with_time(
                id.with("left"),
                target_rect.left() - full_rect.left(),
                0.20,
            );
            let anim_width = ui.ctx().animate_value_with_time(
                id.with("width"),
                target_rect.width(),
                0.20,
            );
            let pill = Rect::from_min_size(
                Pos2::new(full_rect.left() + anim_left, full_rect.top()),
                Vec2::new(anim_width, inner_h),
            );
            let r = (inner_h * 0.5) as u8;
            let pill_fill = if pal.is_dark {
                Color32::from_rgba_unmultiplied(pal.accent.r(), pal.accent.g(), pal.accent.b(), 44)
            } else {
                Color32::from_rgba_unmultiplied(255, 255, 255, 245)
            };
            ui.painter().rect_filled(pill, CornerRadius::same(r), pill_fill);
            ui.painter().rect_stroke(
                pill,
                CornerRadius::same(r),
                Stroke::new(1.0_f32, pal.accent_border),
                StrokeKind::Inside,
            );
            paint_top_specular(ui.painter(), pill, r as f32, pal);
        }

        for (idx, (val, label)) in items.iter().enumerate() {
            let rect = rects[idx];
            let seg_resp = ui.interact(rect, id.with(idx), Sense::click());
            let is_active = idx == active_idx;
            if seg_resp.hovered() && !is_active {
                ui.painter().rect_filled(
                    rect,
                    CornerRadius::same((inner_h * 0.5) as u8),
                    pal.glass_hover,
                );
            }
            let text_color = if is_active {
                if pal.is_dark { pal.text } else { pal.accent }
            } else if seg_resp.hovered() {
                pal.text
            } else {
                pal.text_muted
            };
            ui.painter().text(
                rect.center(),
                egui::Align2::CENTER_CENTER,
                *label,
                font.clone(),
                text_color,
            );
            if seg_resp.clicked() {
                clicked = Some(*val);
            }
        }
    });

    paint_top_specular(ui.painter(), resp.response.rect, height * 0.5, pal);
    clicked
}

/// Frosted specular glass button (clear or accent-tinted).
pub fn glass_button(
    ui: &mut Ui,
    pal: &Palette,
    label: &str,
    tinted: bool,
    enabled: bool,
) -> Response {
    let font = FontId::proportional(12.5);
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_string(), font.clone(), pal.text);
    let size = Vec2::new((galley.size().x + 22.0).max(52.0), 30.0);
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, response) = ui.allocate_exact_size(size, sense);

    let (fill, stroke, text_color) = if !enabled {
        (
            pal.glass_fill,
            pal.border,
            Color32::from_rgba_unmultiplied(pal.text_muted.r(), pal.text_muted.g(), pal.text_muted.b(), 120),
        )
    } else if tinted {
        let f = if response.is_pointer_button_down_on() {
            pal.accent
        } else if response.hovered() {
            Color32::from_rgba_unmultiplied(pal.accent.r(), pal.accent.g(), pal.accent.b(), if pal.is_dark { 66 } else { 44 })
        } else {
            pal.accent_soft
        };
        let tc = if response.is_pointer_button_down_on() {
            Color32::WHITE
        } else if pal.is_dark {
            pal.text
        } else {
            pal.accent
        };
        (f, pal.accent_border, tc)
    } else {
        let f = if response.is_pointer_button_down_on() {
            pal.glass_active
        } else if response.hovered() {
            pal.glass_hover
        } else {
            pal.glass_fill
        };
        let s = if response.hovered() { pal.border_strong } else { pal.border };
        (f, s, pal.text)
    };

    let rounding = 9u8;
    ui.painter().rect_filled(rect, CornerRadius::same(rounding), fill);
    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(rounding),
        Stroke::new(1.0_f32, stroke),
        StrokeKind::Inside,
    );
    if enabled {
        paint_top_specular(ui.painter(), rect, rounding as f32, pal);
    }
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        font,
        text_color,
    );

    if enabled && response.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    response
}

/// Compact pill button for inline card actions.
pub fn mini_chip_button(
    ui: &mut Ui,
    pal: &Palette,
    label: &str,
    accent: Option<Color32>,
) -> Response {
    let font = FontId::proportional(11.5);
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_string(), font.clone(), pal.text);
    let size = Vec2::new((galley.size().x + 14.0).max(34.0), 23.0);
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());

    let fg = accent.unwrap_or(pal.text_muted);
    let fill = if response.hovered() {
        pal.glass_hover
    } else {
        pal.glass_fill
    };
    let border = if response.hovered() {
        accent.unwrap_or(pal.border_strong)
    } else {
        pal.border
    };
    ui.painter().rect_filled(rect, CornerRadius::same(7), fill);
    ui.painter().rect_stroke(rect, CornerRadius::same(7), Stroke::new(1.0_f32, border), StrokeKind::Inside);
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        font,
        if response.hovered() { accent.unwrap_or(pal.text) } else { fg },
    );
    if response.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    response
}

/// Spring-animated glass toggle switch.
pub fn glass_switch(ui: &mut Ui, id_salt: impl std::hash::Hash, pal: &Palette, on: bool, enabled: bool) -> Response {
    let size = Vec2::new(42.0, 24.0);
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, response) = ui.allocate_exact_size(size, sense);
    let id = ui.make_persistent_id(id_salt);
    let t = ui.ctx().animate_bool_with_time(id, on, 0.16);

    let off_fill = if pal.is_dark {
        Color32::from_rgba_unmultiplied(255, 255, 255, 24)
    } else {
        Color32::from_rgba_unmultiplied(15, 23, 42, 32)
    };
    let on_fill = pal.accent;
    let track_fill = lerp_color(off_fill, on_fill, t);

    let r = rect.height() * 0.5;
    ui.painter().rect_filled(rect, CornerRadius::same(r as u8), track_fill);
    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(r as u8),
        Stroke::new(1.0_f32, if on { pal.accent_border } else { pal.border }),
        StrokeKind::Inside,
    );

    let knob_r = r - 3.0;
    let knob_x = egui::lerp((rect.left() + r)..=(rect.right() - r), t);
    let knob_center = Pos2::new(knob_x, rect.center().y);
    ui.painter().circle_filled(knob_center, knob_r, Color32::WHITE);
    ui.painter().circle_stroke(
        knob_center,
        knob_r,
        Stroke::new(0.75_f32, Color32::from_rgba_unmultiplied(0, 0, 0, 36)),
    );

    if enabled && response.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    response
}

/// Compact pill badge (non-interactive).
pub fn badge(ui: &mut Ui, text: &str, fill: Color32, text_color: Color32) {
    let font = FontId::proportional(11.0);
    let galley = ui.painter().layout_no_wrap(text.to_string(), font.clone(), text_color);
    let size = Vec2::new(galley.size().x + 12.0, 20.0);
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    ui.painter().rect_filled(rect, CornerRadius::same(6), fill);
    ui.painter().text(rect.center(), egui::Align2::CENTER_CENTER, text, font, text_color);
}

/// Mechanical tabular numeric ticker smoothed over time.
#[derive(Debug, Default, Clone)]
pub struct TickerBank {
    values: HashMap<&'static str, f64>,
}

impl TickerBank {
    pub fn smooth(&mut self, ctx: &egui::Context, key: &'static str, target: f64) -> f64 {
        let entry = self.values.entry(key).or_insert(target);
        let diff = target - *entry;
        if diff.abs() < 0.5 {
            *entry = target;
        } else {
            let dt = ctx.input(|i| i.stable_dt).clamp(0.004, 0.08) as f64;
            let k = 1.0 - (-10.0 * dt).exp();
            *entry += diff * k;
            ctx.request_repaint();
        }
        *entry
    }
}

/// Native vector QR code painter powered by `qrcode` crate.
pub fn paint_qr_code(ui: &mut Ui, content: &str, size: f32) {
    let Ok(code) = qrcode::QrCode::new(content.as_bytes()) else {
        ui.label("二维码内容过长");
        return;
    };
    let width = code.width();
    let quiet = 3usize;
    let total_modules = width + quiet * 2;
    let module_px = size / total_modules as f32;
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(12), Color32::WHITE);

    for y in 0..width {
        for x in 0..width {
            if code[(x, y)] == qrcode::Color::Dark {
                let min = Pos2::new(
                    rect.left() + (x + quiet) as f32 * module_px,
                    rect.top() + (y + quiet) as f32 * module_px,
                );
                let cell = Rect::from_min_size(min, Vec2::splat(module_px.ceil()));
                painter.rect_filled(cell, 0.0, Color32::from_rgb(15, 23, 42));
            }
        }
    }
}

pub fn latency_color(latency: i64, pal: &Palette) -> Color32 {
    if latency <= 0 {
        if latency == -1 {
            pal.err
        } else {
            pal.text_muted
        }
    } else if latency < 160 {
        pal.ok
    } else if latency < 350 {
        pal.warn
    } else {
        pal.err
    }
}

pub fn latency_label(latency: i64) -> String {
    if latency > 0 {
        format!("{latency} ms")
    } else if latency == -1 {
        "超时".to_string()
    } else {
        "测速".to_string()
    }
}

pub fn horizontal_space_between<L, R>(
    ui: &mut Ui,
    left: impl FnOnce(&mut Ui) -> L,
    right: impl FnOnce(&mut Ui) -> R,
) {
    ui.horizontal(|ui| {
        left(ui);
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            right(ui);
        });
    });
}

fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let mix = |x: u8, y: u8| -> u8 { (x as f32 + (y as f32 - x as f32) * t).round() as u8 };
    Color32::from_rgba_unmultiplied(
        mix(a.r(), b.r()),
        mix(a.g(), b.g()),
        mix(a.b(), b.b()),
        mix(a.a(), b.a()),
    )
}
