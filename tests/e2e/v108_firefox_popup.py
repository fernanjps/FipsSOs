"""Real Gecko image context menu for the cached v102 Wayland run."""
import time

# Bring the already decoded test BMP under the cursor without relying on a
# particular GTK theme, toolbar height or scroll acceleration.
IMAGE_MENU_JS = (
    "window.addEventListener('click',e=>{"
    "const im=document.getElementById('large');"
    "Object.assign(im.style,{position:'fixed',left:(e.clientX-128)+'px',top:(e.clientY-96)+'px'});"
    "requestAnimationFrame(()=>requestAnimationFrame(()=>{new Image().src='/js-ok/image';}));"
    "},{once:true});"
    "window.addEventListener('contextmenu',e=>{if(e.target.id!=='large')return;"
    "new Image().src='/js-ok/contextmenu';"
    "window.addEventListener('click',ev=>{if(ev.button===0&&ev.target.id==='large')"
    "new Image().src='/js-ok/resumed';},{once:true});});"
)


def check_image_menu(qmp, button, wait_for_dom, dump_rgb, ppm_files, move_mouse_to):
    wait_for_dom("image")
    time.sleep(1)
    w, h, before = dump_rgb(qmp, "v108_image", ppm_files)
    button("right", True)
    try:
        time.sleep(0.45)
    finally:
        button("right", False)
    wait_for_dom("contextmenu")

    # Sample the static client area outside the cursor. Require a new painted
    # region, then recovery of the very same pixels before testing the wheel.
    offsets = [3 * (y * w + x) for y in range(160, h - 84, 4)
               for x in range(40, w - 40, 4)
               if abs(x - w // 2) > 28 or abs(y - h // 2) > 28]

    def changed(pixels, indices):
        return [i for i in indices if pixels[i:i+3] != before[i:i+3]]

    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        _, _, opened = dump_rgb(qmp, "v108_menu", ppm_files)
        menu = changed(opened, offsets)
        if len(menu) > 900:
            break
        time.sleep(0.5)
    else:
        raise AssertionError("Firefox received contextmenu but no menu appeared")
    # Enter the second row of the image menu. The same point is over the
    # bitmap once the popup closes, so the next click must reach the page.
    move_mouse_to(qmp, w // 2 + 76, h // 2 + 43)
    time.sleep(1)
    dump_rgb(qmp, "shot_v108_firefox_image_menu", ppm_files, save_png=True)
    qmp.send_key("esc")
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        _, _, closed = dump_rgb(qmp, "v108_closed", ppm_files)
        if len(changed(closed, menu)) * 20 < len(menu):
            button("left", True)
            time.sleep(0.45)
            button("left", False)
            wait_for_dom("resumed")
            print("[PASS] Firefox image context menu painted, Escape restored pixels and first click reached image")
            return
        time.sleep(0.5)
    raise AssertionError("Firefox menu pixels persisted after Escape")
