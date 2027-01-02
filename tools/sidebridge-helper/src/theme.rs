//! BridgeHelper 玻璃深蓝橙主题（第三版选定）：
//! 深蓝底 #10192B + 橙色强调 #F86818，半透明玻璃卡片描边。
//! 只管视觉：颜色、控件样式、卡片、左侧导航项、向导步骤条；
//! 不碰任何状态机/业务逻辑。

use eframe::egui::{self, Color32, CornerRadius, Frame, Margin, RichText, Stroke};

/// 深蓝底。
pub const BG: Color32 = Color32::from_rgb(0x10, 0x19, 0x2B);
/// 更深一档（侧栏/弹窗）。
pub const BG_DEEP: Color32 = Color32::from_rgb(0x0B, 0x12, 0x20);
/// 橙色强调（主按钮/选中/当前步）。
pub const ORANGE: Color32 = Color32::from_rgb(0xF8, 0x68, 0x18);
/// 橙色浅一档（链接/悬停文字）。
pub const ORANGE_LIGHT: Color32 = Color32::from_rgb(0xFF, 0x8A, 0x3D);
/// 主文字。
pub const TEXT: Color32 = Color32::from_rgb(0xED, 0xF2, 0xFA);
/// 次要文字。
pub const MUTED: Color32 = Color32::from_rgb(0x9A, 0xA8, 0xC2);
/// 玻璃卡片填充（半透明白，透出底色光晕；预乘写法与
/// from_rgba_unmultiplied(255,255,255,14) 等价且可作 const）。
pub const CARD_FILL: Color32 = Color32::from_rgba_premultiplied(14, 14, 14, 14);
/// 玻璃卡片描边（同上，白色 alpha 34）。
pub const CARD_STROKE: Color32 = Color32::from_rgba_premultiplied(34, 34, 34, 34);
pub const SUCCESS: Color32 = Color32::from_rgb(0x3D, 0xD6, 0x8F);
pub const WARN: Color32 = Color32::from_rgb(0xFF, 0xB0, 0x20);
pub const DANGER: Color32 = Color32::from_rgb(0xFF, 0x6B, 0x6B);

fn alpha(c: Color32, a: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a)
}

/// 把主题套到 egui 上下文（启动时调一次）。
pub fn apply(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();
    style.text_styles.insert(
        egui::TextStyle::Heading,
        egui::FontId::new(22.0, egui::FontFamily::Proportional),
    );
    style.text_styles.insert(
        egui::TextStyle::Body,
        egui::FontId::new(14.0, egui::FontFamily::Proportional),
    );
    style.text_styles.insert(
        egui::TextStyle::Button,
        egui::FontId::new(14.5, egui::FontFamily::Proportional),
    );
    style.text_styles.insert(
        egui::TextStyle::Small,
        egui::FontId::new(12.0, egui::FontFamily::Proportional),
    );
    style.text_styles.insert(
        egui::TextStyle::Monospace,
        egui::FontId::new(13.0, egui::FontFamily::Monospace),
    );
    style.spacing.item_spacing = egui::vec2(10.0, 10.0);
    style.spacing.button_padding = egui::vec2(14.0, 8.0);
    style.spacing.interact_size = egui::vec2(44.0, 36.0);

    let mut v = egui::Visuals::dark();
    v.dark_mode = true;
    v.override_text_color = Some(TEXT);
    v.hyperlink_color = ORANGE_LIGHT;
    v.warn_fg_color = WARN;
    v.error_fg_color = DANGER;
    v.panel_fill = BG;
    v.window_fill = Color32::from_rgba_unmultiplied(0x0D, 0x16, 0x26, 248);
    v.window_stroke = Stroke::new(1.0, CARD_STROKE);
    v.window_corner_radius = CornerRadius::same(16);
    v.menu_corner_radius = CornerRadius::same(12);
    v.faint_bg_color = Color32::from_rgba_unmultiplied(255, 255, 255, 10);
    v.extreme_bg_color = Color32::from_rgba_unmultiplied(0, 0, 0, 90);
    v.code_bg_color = Color32::from_rgba_unmultiplied(0, 0, 0, 90);
    v.selection.bg_fill = alpha(ORANGE, 90);
    v.selection.stroke = Stroke::new(1.0, ORANGE);
    v.text_cursor.stroke = Stroke::new(2.0, ORANGE_LIGHT);
    v.interact_cursor = Some(egui::CursorIcon::PointingHand);
    v.popup_shadow = egui::Shadow {
        offset: [0, 12],
        blur: 32,
        spread: 0,
        color: Color32::from_rgba_unmultiplied(0, 0, 0, 140),
    };

    let w = &mut v.widgets;
    w.noninteractive.bg_fill = CARD_FILL;
    w.noninteractive.weak_bg_fill = Color32::TRANSPARENT;
    w.noninteractive.bg_stroke = Stroke::new(1.0, CARD_STROKE);
    w.noninteractive.fg_stroke = Stroke::new(1.0, TEXT);
    w.noninteractive.corner_radius = CornerRadius::same(12);

    w.inactive.bg_fill = Color32::from_rgba_unmultiplied(255, 255, 255, 16);
    w.inactive.weak_bg_fill = Color32::from_rgba_unmultiplied(255, 255, 255, 16);
    w.inactive.bg_stroke = Stroke::new(1.0, CARD_STROKE);
    w.inactive.fg_stroke = Stroke::new(1.0, TEXT);
    w.inactive.corner_radius = CornerRadius::same(12);

    w.hovered.bg_fill = alpha(ORANGE, 40);
    w.hovered.weak_bg_fill = alpha(ORANGE, 40);
    w.hovered.bg_stroke = Stroke::new(1.0, alpha(ORANGE, 170));
    w.hovered.fg_stroke = Stroke::new(1.0, Color32::WHITE);
    w.hovered.corner_radius = CornerRadius::same(12);
    w.hovered.expansion = 1.0;

    w.active.bg_fill = ORANGE;
    w.active.weak_bg_fill = ORANGE;
    w.active.bg_stroke = Stroke::new(1.0, ORANGE);
    w.active.fg_stroke = Stroke::new(1.0, Color32::WHITE);
    w.active.corner_radius = CornerRadius::same(12);
    w.active.expansion = 1.0;

    w.open.bg_fill = alpha(ORANGE, 40);
    w.open.weak_bg_fill = alpha(ORANGE, 40);
    w.open.bg_stroke = Stroke::new(1.0, alpha(ORANGE, 170));
    w.open.fg_stroke = Stroke::new(1.0, Color32::WHITE);
    w.open.corner_radius = CornerRadius::same(12);

    style.visuals = v;
    ctx.set_style(style);
}

/// 中央区背景：深蓝底 + 橙/蓝光晕，玻璃卡片透出层次。
pub fn paint_backdrop(ui: &egui::Ui) {
    let rect = ui.max_rect();
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::ZERO, BG);
    p.circle_filled(
        egui::pos2(rect.right() - 60.0, rect.top() + 30.0),
        240.0,
        alpha(ORANGE, 16),
    );
    p.circle_filled(
        egui::pos2(rect.left() + 90.0, rect.bottom() - 40.0),
        260.0,
        Color32::from_rgba_unmultiplied(0x1D, 0x4E, 0xD8, 30),
    );
    p.circle_filled(
        egui::pos2(rect.center().x + 160.0, rect.center().y - 120.0),
        150.0,
        alpha(ORANGE, 8),
    );
}

/// 玻璃卡片：半透明填充 + 细描边 + 圆角。
pub fn card<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    Frame::new()
        .fill(CARD_FILL)
        .stroke(Stroke::new(1.0, CARD_STROKE))
        .corner_radius(CornerRadius::same(16))
        .inner_margin(Margin::same(18))
        .show(ui, add)
        .inner
}

/// 带色调的提示卡片（错误红/提醒橙/成功绿）。
pub fn tinted_card<R>(
    ui: &mut egui::Ui,
    color: Color32,
    add: impl FnOnce(&mut egui::Ui) -> R,
) -> R {
    Frame::new()
        .fill(alpha(color, 26))
        .stroke(Stroke::new(1.0, alpha(color, 110)))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(Margin::same(14))
        .show(ui, add)
        .inner
}

/// 卡片小标题：橙点 + 粗体字。
pub fn section_title(ui: &mut egui::Ui, text: &str) {
    ui.horizontal(|ui| {
        let (rect, _) = ui.allocate_exact_size(egui::vec2(10.0, 18.0), egui::Sense::hover());
        ui.painter()
            .circle_filled(rect.center(), 4.0, ORANGE);
        ui.label(RichText::new(text).size(15.0).strong().color(TEXT));
    });
    ui.add_space(4.0);
}

/// 页面大标题 + 副标题。
pub fn page_title(ui: &mut egui::Ui, title: &str, subtitle: &str) {
    ui.label(RichText::new(title).size(23.0).strong().color(TEXT));
    if !subtitle.is_empty() {
        ui.label(RichText::new(subtitle).size(14.0).color(MUTED));
    }
    ui.add_space(6.0);
}

/// 状态徽标（已连接/已登录等）。
pub fn badge(ui: &mut egui::Ui, text: &str, color: Color32) {
    Frame::new()
        .fill(alpha(color, 34))
        .stroke(Stroke::new(1.0, alpha(color, 130)))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(10, 3))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(13.0).strong().color(color));
        });
}

/// 主操作按钮：橙底白字，占满可用宽度。
pub fn primary_button(
    ui: &mut egui::Ui,
    text: &str,
    enabled: bool,
    height: f32,
) -> egui::Response {
    ui.add_enabled(
        enabled,
        egui::Button::new(
            RichText::new(text)
                .size(15.0)
                .strong()
                .color(Color32::WHITE),
        )
        .fill(ORANGE)
        .stroke(Stroke::new(1.0, ORANGE))
        .corner_radius(CornerRadius::same(12))
        .min_size(egui::vec2(ui.available_width(), height)),
    )
}

/// 危险操作按钮（确认关闭/撤销类）：红底白字，占满可用宽度。
pub fn danger_button(
    ui: &mut egui::Ui,
    text: &str,
    enabled: bool,
    height: f32,
) -> egui::Response {
    ui.add_enabled(
        enabled,
        egui::Button::new(
            RichText::new(text)
                .size(15.0)
                .strong()
                .color(Color32::WHITE),
        )
        .fill(Color32::from_rgb(0xC0, 0x39, 0x2B))
        .stroke(Stroke::new(1.0, DANGER))
        .corner_radius(CornerRadius::same(12))
        .min_size(egui::vec2(ui.available_width(), height)),
    )
}

/// 弹窗玻璃框：深蓝半透明 + 描边 + 圆角（二级弹窗统一）。
pub fn dialog_frame() -> Frame {
    Frame::new()
        .fill(Color32::from_rgba_unmultiplied(0x0D, 0x16, 0x26, 248))
        .stroke(Stroke::new(1.0, CARD_STROKE))
        .corner_radius(CornerRadius::same(16))
        .inner_margin(Margin::same(18))
}

/// 左侧导航项：选中橙底半透明 + 左侧橙条，未选透明、悬停微亮。
pub fn nav_item(
    ui: &mut egui::Ui,
    label: &str,
    selected: bool,
    enabled: bool,
) -> egui::Response {
    let width = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(
        egui::vec2(width, 44.0),
        if enabled {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        },
    );
    let p = ui.painter();
    if selected {
        // 预览图选中态：实橙底白字。
        p.rect_filled(rect, CornerRadius::same(12), ORANGE);
    } else if enabled && resp.hovered() {
        p.rect_filled(
            rect,
            CornerRadius::same(12),
            Color32::from_rgba_unmultiplied(255, 255, 255, 14),
        );
    }
    let color = if !enabled {
        alpha(MUTED, 110)
    } else if selected {
        Color32::WHITE
    } else {
        TEXT
    };
    p.text(
        egui::pos2(rect.left() + 18.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        label,
        egui::FontId::new(15.0, egui::FontFamily::Proportional),
        color,
    );
    resp
}

/// 向导步骤条：圆点（完成打勾/当前橙/未到灰）+ 连接线 + 步名。
pub fn step_bar(ui: &mut egui::Ui, labels: &[&str], cur: usize) {
    let n = labels.len().max(1);
    let width = ui.available_width();
    let (rect, _) =
        ui.allocate_exact_size(egui::vec2(width, 58.0), egui::Sense::hover());
    let p = ui.painter();
    let slot = width / n as f32;
    let cy = rect.top() + 16.0;
    let center = |i: usize| egui::pos2(rect.left() + slot * (i as f32 + 0.5), cy);
    // 连接线先画，圆点盖上去。
    for i in 0..n.saturating_sub(1) {
        let done = i < cur;
        p.line_segment(
            [center(i), center(i + 1)],
            Stroke::new(
                3.0,
                if done {
                    ORANGE
                } else {
                    Color32::from_rgba_unmultiplied(255, 255, 255, 40)
                },
            ),
        );
    }
    for (i, label) in labels.iter().enumerate() {
        let c = center(i);
        if i < cur {
            p.circle_filled(c, 13.0, ORANGE);
            p.text(
                c,
                egui::Align2::CENTER_CENTER,
                "✓",
                egui::FontId::new(14.0, egui::FontFamily::Proportional),
                Color32::WHITE,
            );
        } else if i == cur {
            p.circle_filled(c, 15.0, alpha(ORANGE, 60));
            p.circle_filled(c, 13.0, ORANGE);
            p.text(
                c,
                egui::Align2::CENTER_CENTER,
                format!("{}", i + 1),
                egui::FontId::new(14.0, egui::FontFamily::Proportional),
                Color32::WHITE,
            );
        } else {
            p.circle_filled(
                c,
                13.0,
                Color32::from_rgba_unmultiplied(255, 255, 255, 18),
            );
            p.circle_stroke(c, 13.0, Stroke::new(1.0, CARD_STROKE));
            p.text(
                c,
                egui::Align2::CENTER_CENTER,
                format!("{}", i + 1),
                egui::FontId::new(14.0, egui::FontFamily::Proportional),
                MUTED,
            );
        }
        p.text(
            egui::pos2(c.x, rect.top() + 44.0),
            egui::Align2::CENTER_CENTER,
            *label,
            egui::FontId::new(13.0, egui::FontFamily::Proportional),
            if i == cur { TEXT } else { MUTED },
        );
    }
}

/// 次级按钮：玻璃描边、白字，占满可用宽度（取消/重发/跳过等）。
pub fn secondary_button(
    ui: &mut egui::Ui,
    text: &str,
    enabled: bool,
    height: f32,
) -> egui::Response {
    ui.add_enabled(
        enabled,
        egui::Button::new(RichText::new(text).size(15.0).color(TEXT))
            .fill(Color32::from_rgba_unmultiplied(255, 255, 255, 12))
            .stroke(Stroke::new(1.0, CARD_STROKE))
            .corner_radius(CornerRadius::same(12))
            .min_size(egui::vec2(ui.available_width(), height)),
    )
}

/// 行内次级按钮：玻璃描边，宽度随文字（刷新/复制诊断/取消等待等）。
pub fn inline_button(ui: &mut egui::Ui, text: &str, enabled: bool) -> egui::Response {
    ui.add_enabled(
        enabled,
        egui::Button::new(RichText::new(text).size(15.0).color(TEXT))
            .fill(Color32::from_rgba_unmultiplied(255, 255, 255, 12))
            .stroke(Stroke::new(1.0, CARD_STROKE))
            .corner_radius(CornerRadius::same(10))
            .min_size(egui::vec2(0.0, 38.0)),
    )
}

/// 行内危险描边按钮：红字红描边透明底（撤销令牌入口、退出登录）。
pub fn inline_danger_outline(
    ui: &mut egui::Ui,
    text: &str,
    enabled: bool,
) -> egui::Response {
    ui.add_enabled(
        enabled,
        egui::Button::new(RichText::new(text).size(15.0).color(DANGER))
            .fill(alpha(DANGER, 16))
            .stroke(Stroke::new(1.0, alpha(DANGER, 140)))
            .corner_radius(CornerRadius::same(10))
            .min_size(egui::vec2(0.0, 38.0)),
    )
}

/// 中英分段开关：选中半边实橙，未选玻璃；点哪边返回哪边
/// （true=左边）。已选中的再点不返回，避免无谓持久化。
pub fn segmented2(
    ui: &mut egui::Ui,
    left: &str,
    right: &str,
    left_selected: bool,
) -> Option<bool> {
    let width = ui.available_width();
    let (rect, _) =
        ui.allocate_exact_size(egui::vec2(width, 42.0), egui::Sense::hover());
    let p = ui.painter();
    p.rect_filled(
        rect,
        CornerRadius::same(12),
        Color32::from_rgba_unmultiplied(255, 255, 255, 10),
    );
    p.rect_stroke(
        rect,
        CornerRadius::same(12),
        Stroke::new(1.0, CARD_STROKE),
        egui::StrokeKind::Inside,
    );
    let half = egui::vec2(rect.width() / 2.0 - 3.0, rect.height() - 6.0);
    let left_rect = egui::Rect::from_min_size(rect.min + egui::vec2(3.0, 3.0), half);
    let right_rect =
        egui::Rect::from_min_size(rect.min + egui::vec2(rect.width() / 2.0, 3.0), half);
    for (r, label, selected) in [
        (left_rect, left, left_selected),
        (right_rect, right, !left_selected),
    ] {
        if selected {
            p.rect_filled(r, CornerRadius::same(9), ORANGE);
        }
        p.text(
            r.center(),
            egui::Align2::CENTER_CENTER,
            label,
            egui::FontId::new(15.0, egui::FontFamily::Proportional),
            if selected { Color32::WHITE } else { MUTED },
        );
    }
    let left_resp = ui.interact(left_rect, ui.id().with("seg-left"), egui::Sense::click());
    let right_resp = ui.interact(right_rect, ui.id().with("seg-right"), egui::Sense::click());
    if left_resp.clicked() && !left_selected {
        Some(true)
    } else if right_resp.clicked() && left_selected {
        Some(false)
    } else {
        None
    }
}

/// 侧栏标志：深蓝圆角方块 + 橙色波浪线（与 exe 图标一致）。
pub fn logo_mark(ui: &mut egui::Ui, size: f32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same(10), BG);
    p.rect_stroke(
        rect,
        CornerRadius::same(10),
        Stroke::new(1.0, CARD_STROKE),
        egui::StrokeKind::Inside,
    );
    let mut points = Vec::new();
    for i in 0..=24 {
        let t = i as f32 / 24.0;
        let x = rect.left() + 5.0 + t * (size - 10.0);
        let y = rect.center().y - (t * std::f32::consts::TAU).sin() * size * 0.16;
        points.push(egui::pos2(x, y));
    }
    p.add(egui::Shape::line(points, Stroke::new(2.5, ORANGE)));
}

/// 橙色转圈（忙碌/连接中统一）。
pub fn spinner(ui: &mut egui::Ui) {
    ui.add(egui::Spinner::new().color(ORANGE_LIGHT).size(20.0));
}
