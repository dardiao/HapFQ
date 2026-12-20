//! macOS 27 菜单图片正道修复实验（3.0.0-alpha）：swizzle `setImage:`。
//!
//! macOS 27 起 NSMenu 默认隐藏菜单项图片（链接 27 SDK 的应用连非符号图
//! 也隐藏），正道是逐项设 `preferredImageVisibility = .visible`
//! （原始值 1）。muda 0.22.3 不暴露 NSMenuItem 句柄、objc2-app-kit
//! 0.3.2 未绑定该 API，故在托盘进程里交换 `setImage:` 实现：先调原
//! 实现，再在「图片非空 + 对象响应新选择器」时顺带设可见性。
//! macOS <27 无此选择器，守卫自动 no-op。安装结果进 tray-menu.log
//! 标记（imgvis=visible / imgvis=swizzle-failed），真机一眼可判。
//! 设计依据：~/workspace/proactivity/2026-12-20-hapfq-macos27-menu-image/
//!
//! 交换装在 NSMenuItem 基类上（alpha.2 审计修正）：muda 的
//! MudaNSMenuItem 不重写 setImage:，若在子类上取方法再
//! set_implementation，改的其实是基类的 Method，而原实现只挂在
//! 子类名下——进程内任何普通 NSMenuItem（如 WebKit 右键菜单项、
//! 系统标准菜单项）调 setImage: 都会因找不到 hapfq_setImage:
//! 崩溃。装在基类 + 原实现 IMP 直调，全部 NSMenuItem 及其子类
//! 都安全。
//!
//! alpha.4 状态列圆点：用户要求「核心」圆点与 TUN 的 ✓ 同列
//! （菜单三列：状态列 | 图片列 | 文字），图片列圆点与勾选列差一格。
//! 「核心」项改用 CheckMenuItem（state 与核心开关同步），圆点改走
//! 状态列：swizzle `setState:`，原实现后只对「核心」项补设
//! onStateImage（四态同色圆点）/ offStateImage（灰点）。目标识别
//! 靠 Muda 类名（包含匹配——muda 0.22.3 运行时类名带模块路径与
//! 版本后缀，相等匹配永不命中）+ 精确标题「核心」首次命中后写
//! tag 标记（CORE_MENU_ITEM_TAG），TUN/系统代理/节点等真勾选项
//! 标题不同、永不写 tag，系统默认 ✓ 不受影响。状态图内容由托盘
//! 侧在建菜单/原地同步前写入的全局上下文决定（当前
//! TrayIconState + core_running）。macOS 27 是否隐藏状态图片
//! 未知，日志标记 stateimg=on/off/failed + 真机截图定案；failed
//! 含目标从未命中一因（TARGET_MATCHED，防把判定失效误诊为系统
//! 隐藏）。状态 swizzle 装不上时托盘侧回退 alpha.3 图片列路径
//! （setImage swizzle 保留）。

use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImgVisState {
    Installed,
    Failed,
}

static STATE: OnceLock<ImgVisState> = OnceLock::new();
/// 原 setImage: 实现地址（交换后直调，不经选择器派发）
static ORIG_IMP: OnceLock<usize> = OnceLock::new();
/// setState: 交换安装状态（状态列圆点）
static STATE_COLUMN_STATE: OnceLock<ImgVisState> = OnceLock::new();
/// 原 setState: 实现地址（交换后直调）
static ORIG_STATE_IMP: OnceLock<usize> = OnceLock::new();
/// 状态列上下文：pack_core_state_context 打包（图标状态 + 核心开关）
static CORE_STATE_CONTEXT: AtomicU8 = AtomicU8::new(0);
/// 状态图生成失败标记（PNG/NSImage 任一失败置位，日志报 failed）
static STATE_IMAGE_FAILED: AtomicBool = AtomicBool::new(false);
/// 状态列目标命中标记：setState swizzle 首次成功识别「核心」项时
/// 置位。建菜单 set_checked 在打日志行之前必经 swizzle，日志时
/// 仍未命中即目标判定失效（如类名形态变化），stateimg 报 failed
/// 而非 on——区分「实验没命中目标」与「系统隐藏状态图」，防误诊。
static TARGET_MATCHED: AtomicBool = AtomicBool::new(false);
/// 四色状态圆点图缓存（Retained::into_raw 泄漏，进程生命周期内复用）
static DOT_IMAGES: OnceLock<[usize; 4]> = OnceLock::new();

/// 安装 swizzle（主线程、事件循环与首次建菜单之前调用一次，幂等）：
/// setImage:（图片列正道修复）与 setState:（状态列圆点）一并装。
pub fn install() -> ImgVisState {
    let _ = install_state_column();
    *STATE.get_or_init(install_inner)
}

/// tray-menu.log 标记：实验是否装上（真机判读圆点空白是交换没命中
/// 还是系统仍隐藏）。
pub fn marker() -> &'static str {
    match install() {
        ImgVisState::Installed => "imgvis=visible",
        ImgVisState::Failed => "imgvis=swizzle-failed",
    }
}

/// 状态列 swizzle 是否装上（托盘侧据此决定「核心」走 CheckMenuItem
/// 状态列还是回退图片列 IconMenuItem）。
pub fn state_column_installed() -> bool {
    install_state_column() == ImgVisState::Installed
}

/// tray-menu.log 状态列标记：on=状态列实验生效（交换装上、状态图
/// 就绪且「核心」目标已命中），off=回退图片列（常量关闭），
/// failed=交换没装上、状态图生成失败，或目标从未命中（建菜单
/// set_checked 在日志行前必经 swizzle，未命中即判定失效）。
pub fn state_marker(enabled: bool) -> &'static str {
    if !enabled {
        return "stateimg=off";
    }
    if state_column_installed() && !STATE_IMAGE_FAILED.load(Ordering::Relaxed) && TARGET_MATCHED.load(Ordering::Relaxed) {
        "stateimg=on"
    } else {
        "stateimg=failed"
    }
}

/// 托盘侧在建菜单/原地同步调用 set_checked 之前写入当前状态，
/// setState swizzle 据此选 on 图颜色（菜单构建期 setState 同样命中）。
pub fn set_core_state_context(state: hapfq_core::tray::TrayIconState, core_running: bool) {
    CORE_STATE_CONTEXT.store(hapfq_core::tray::pack_core_state_context(state, core_running), Ordering::Relaxed);
}

fn install_inner() -> ImgVisState {
    use objc2::runtime::{AnyClass, Imp};
    use objc2::sel;
    let Some(class) = AnyClass::get(c"NSMenuItem") else { return ImgVisState::Failed };
    let Some(method) = class.instance_method(sel!(setImage:)) else { return ImgVisState::Failed };
    let _ = ORIG_IMP.set(method.implementation() as usize);
    let imp: Imp = unsafe { std::mem::transmute(hapfq_set_image as unsafe extern "C-unwind" fn(*mut objc2::runtime::AnyObject, objc2::runtime::Sel, *mut objc2::runtime::AnyObject)) };
    unsafe { method.set_implementation(imp) };
    ImgVisState::Installed
}

fn install_state_column() -> ImgVisState {
    *STATE_COLUMN_STATE.get_or_init(|| {
        use objc2::runtime::{AnyClass, Imp};
        use objc2::sel;
        let Some(class) = AnyClass::get(c"NSMenuItem") else { return ImgVisState::Failed };
        let Some(method) = class.instance_method(sel!(setState:)) else { return ImgVisState::Failed };
        let _ = ORIG_STATE_IMP.set(method.implementation() as usize);
        let imp: Imp = unsafe { std::mem::transmute(hapfq_set_state as unsafe extern "C-unwind" fn(*mut objc2::runtime::AnyObject, objc2::runtime::Sel, isize)) };
        unsafe { method.set_implementation(imp) };
        ImgVisState::Installed
    })
}

/// 交换后的 setImage:：先直调原实现，再按纯判定顺带设可见性。
/// 图片置空（清除图标）时不设；系统无新选择器时不设。
unsafe extern "C-unwind" fn hapfq_set_image(this: *mut objc2::runtime::AnyObject, cmd: objc2::runtime::Sel, image: *mut objc2::runtime::AnyObject) {
    use objc2::sel;
    if let Some(&orig) = ORIG_IMP.get() {
        let orig_fn: unsafe extern "C-unwind" fn(*mut objc2::runtime::AnyObject, objc2::runtime::Sel, *mut objc2::runtime::AnyObject) = unsafe { std::mem::transmute(orig) };
        unsafe { orig_fn(this, cmd, image) };
    }
    let obj: &objc2::runtime::AnyObject = unsafe { &*this };
    let responds: bool = unsafe { objc2::msg_send![obj, respondsToSelector: sel!(setPreferredImageVisibility:)] };
    if hapfq_core::tray::menu_image_should_show(!image.is_null(), responds) {
        let _: () = unsafe { objc2::msg_send![obj, setPreferredImageVisibility: hapfq_core::tray::MENU_IMAGE_VISIBILITY_VISIBLE] };
    }
}

/// 交换后的 setState:：先直调原实现，再只对「核心」项补设状态图。
/// 目标识别：tag 已标记，或 Muda 类名 + 精确标题「核心」（首次命中
/// 写 tag，后续按 tag 走）；真勾选项不命中，系统默认 ✓ 保持原样。
/// 状态图按全局上下文选色：on=四态同色圆点，off=灰点；顺带设
/// preferredImageVisibility=1（状态图若与图片列同政策一并 opt-in）。
unsafe extern "C-unwind" fn hapfq_set_state(this: *mut objc2::runtime::AnyObject, cmd: objc2::runtime::Sel, state: isize) {
    use objc2::sel;
    if let Some(&orig) = ORIG_STATE_IMP.get() {
        let orig_fn: unsafe extern "C-unwind" fn(*mut objc2::runtime::AnyObject, objc2::runtime::Sel, isize) = unsafe { std::mem::transmute(orig) };
        unsafe { orig_fn(this, cmd, state) };
    }
    let obj: &objc2::runtime::AnyObject = unsafe { &*this };
    let item: &objc2_app_kit::NSMenuItem = unsafe { &*this.cast() };
    let title = item.title().to_string();
    let class_name = obj.class().name().to_string_lossy();
    let tag: isize = unsafe { objc2::msg_send![obj, tag] };
    if !hapfq_core::tray::core_state_image_target(&title, &class_name, tag) {
        return;
    }
    TARGET_MATCHED.store(true, Ordering::Relaxed);
    if tag != hapfq_core::tray::CORE_MENU_ITEM_TAG {
        let _: () = unsafe { objc2::msg_send![obj, setTag: hapfq_core::tray::CORE_MENU_ITEM_TAG] };
    }
    let Some((icon_state, core_running)) = hapfq_core::tray::unpack_core_state_context(CORE_STATE_CONTEXT.load(Ordering::Relaxed)) else {
        return;
    };
    let images = hapfq_core::tray::core_state_images(icon_state, core_running);
    match (dot_image(images.on), dot_image(images.off)) {
        (Some(on), Some(off)) => unsafe {
            item.setOnStateImage(Some(&*on.cast()));
            item.setOffStateImage(Some(&*off.cast()));
        },
        _ => {
            STATE_IMAGE_FAILED.store(true, Ordering::Relaxed);
            return;
        }
    }
    let responds: bool = unsafe { objc2::msg_send![obj, respondsToSelector: sel!(setPreferredImageVisibility:)] };
    if hapfq_core::tray::menu_image_should_show(true, responds) {
        let _: () = unsafe { objc2::msg_send![obj, setPreferredImageVisibility: hapfq_core::tray::MENU_IMAGE_VISIBILITY_VISIBLE] };
    }
}

/// 状态圆点图是否可生成（托盘侧建菜单前探一次）：生成失败时
/// 回退图片列，不让「核心」项停在默认 ✓/空白形态。
pub fn state_images_ready() -> bool {
    use hapfq_core::tray::CoreDot;
    let ok = [CoreDot::Gray, CoreDot::Blue, CoreDot::Yellow, CoreDot::Green].iter().all(|d| dot_image(*d).is_some());
    if !ok {
        STATE_IMAGE_FAILED.store(true, Ordering::Relaxed);
    }
    ok
}

/// 状态圆点图（按种类缓存）：core_dot_icon_rgba 自绘 32px RGBA →
/// PNG → NSImage，尺寸设为状态列宽 16pt，非模板图保留颜色。
fn dot_image(dot: hapfq_core::tray::CoreDot) -> Option<*mut objc2::runtime::AnyObject> {
    use hapfq_core::tray::CoreDot;
    let idx = match dot {
        CoreDot::Gray => 0,
        CoreDot::Blue => 1,
        CoreDot::Yellow => 2,
        CoreDot::Green => 3,
    };
    let images = DOT_IMAGES.get_or_init(|| {
        [
            make_dot_image(CoreDot::Gray),
            make_dot_image(CoreDot::Blue),
            make_dot_image(CoreDot::Yellow),
            make_dot_image(CoreDot::Green),
        ]
    });
    let ptr = images[idx];
    if ptr == 0 { None } else { Some(ptr as *mut objc2::runtime::AnyObject) }
}

fn make_dot_image(dot: hapfq_core::tray::CoreDot) -> usize {
    use hapfq_core::tray::{CoreDot, TrayIconState};
    use image::ImageEncoder;
    use objc2::AllocAnyThread;
    let state = match dot {
        CoreDot::Gray => TrayIconState::Gray,
        CoreDot::Blue => TrayIconState::Blue,
        CoreDot::Yellow => TrayIconState::Yellow,
        CoreDot::Green => TrayIconState::Green,
    };
    let rgba = hapfq_core::tray::core_dot_icon_rgba(state);
    let mut png = Vec::new();
    let ok = image::codecs::png::PngEncoder::new(&mut png)
        .write_image(&rgba, hapfq_core::tray::CORE_DOT_ICON_SIZE, hapfq_core::tray::CORE_DOT_ICON_SIZE, image::ExtendedColorType::Rgba8)
        .is_ok();
    if !ok {
        return 0;
    }
    let data = objc2_foundation::NSData::with_bytes(&png);
    let Some(image) = objc2_app_kit::NSImage::initWithData(objc2_app_kit::NSImage::alloc(), &data) else {
        return 0;
    };
    image.setSize(objc2_foundation::NSSize::new(hapfq_core::tray::CORE_STATE_IMAGE_SIZE_PT, hapfq_core::tray::CORE_STATE_IMAGE_SIZE_PT));
    image.setTemplate(false);
    objc2::rc::Retained::into_raw(image) as usize
}
