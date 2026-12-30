#include "cpp_userland/wayland/wl_server.hpp"
#include "cpp_userland/ui_clipboard.hpp"
#include "cpp_userland/ui_keyboard_es.hpp"
#include "cpp_userland/wayland/wl_keymap.hpp"
#include <cassert>
#include <csignal>
#include <cstring>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

using namespace fipsos::wl;
namespace fipsos::ui { CompositorState g_ui{}; }
extern "C" void test_pcm();
extern "C" {
void* xkb_context_new(int);
void* xkb_keymap_new_from_string(void*, const char*, int, int);
void* xkb_state_new(void*);
int xkb_state_update_mask(void*, unsigned, unsigned, unsigned, unsigned, unsigned, unsigned);
unsigned xkb_state_key_get_utf32(void*, unsigned);
void xkb_state_unref(void*);
void xkb_keymap_unref(void*);
void xkb_context_unref(void*);
}

static constexpr char mime[] = "text/plain;charset=utf-8";
static void request(WlClient& c, unsigned id, int op, WlMsgBuilder& b) {
    WlMsgReader r{};
    r.init(b.buf,b.finish());
    auto* obj = wl_find_obj(c,id);
    assert(obj);
    wl_data_request(c,*obj,op,r);
    assert(!c.disconnecting);
}
static unsigned last_offer(WlClient& c) {
    unsigned id = 0;
    for (auto& obj : c.objs) if (obj.kind == WlObjKind::DataOffer) id = obj.id;
    assert(id >= 0xff000000U);
    return id;
}
static void receive_pipe(WlClient& c, int fd) {
    WlMsgBuilder b{};
    b.begin(last_offer(c),1);
    b.put_str(mime);
    c.rx_fds[c.rx_fd_cnt++] = fd;
    request(c,b.obj_id,1,b);
    assert(!c.rx_fd_cnt);
}
static void send_text(WlClient& c, WlClient& peer) {
    assert(wl_client_flush(c));
    assert(wl_client_recv(peer) == 1);
    WlMsgHeader h{};
    assert(wl_parse_header(peer.rx_buf,peer.rx_len,h)==1 && h.opcode==1 && h.obj_id==7);
    int fd = wl_client_pop_fd(peer);
    assert(fd >= 0 && write(fd,"Hola",4)==4);
    close(fd);
    peer.rx_len=0;
}

static void clipboard_test() {
    auto& src=g_wl.clients[0];
    auto& dst=g_wl.clients[1];
    auto& peer=g_wl.clients[2];
    int sv[2], p[2];
    assert(socketpair(AF_UNIX,SOCK_STREAM,0,sv)==0);
    src.active=dst.active=peer.active=true;
    src.fd=sv[0]; peer.fd=sv[1]; dst.fd=sv[1];
    src.kbd_focus_surf=12;
    assert(wl_add_obj(src,7,WlObjKind::DataSource,3,0));
    assert(wl_add_obj(src,8,WlObjKind::DataDevice,3,-1));
    assert(wl_add_obj(dst,9,WlObjKind::DataDevice,3,-1));
    WlMsgBuilder b{};
    b.begin(7,0); b.put_str(mime); request(src,7,0,b);
    b.begin(8,1); b.put_u32(7); b.put_u32(1); request(src,8,1,b);
    assert(!dst.tx_len && src.tx_fd_cnt==1);
    WlMsgHeader h{};
    assert(wl_parse_header(src.tx_buf,src.tx_len,h)==1 && h.opcode==0 && h.obj_id==8);
    // Consume announcement bytes before examining the source's send event.
    assert(wl_client_flush(src));
    assert(wl_client_recv(peer)==1);
    while (!peer.rx_fd_cnt) assert(wl_client_recv(peer)==1);
    int fd=wl_client_pop_fd(peer);
    assert(fd>=0 && write(fd,"Hola",4)==4);
    close(fd);
    peer.rx_len=0;
    wl_data_poll(); wl_data_poll();
    assert(!strcmp(clipboard_get(),"Hola"));
    src.kbd_focus_surf=0; dst.kbd_focus_surf=13;
    wl_data_focus(dst);
    assert(pipe(p)==0);
    receive_pipe(dst,p[1]);
    send_text(src,peer);
    char text[8]{};
    assert(read(p[0],text,8)==4 && !strcmp(text,"Hola"));
    assert(read(p[0],text,1)==0); close(p[0]);
    clipboard_set_cstr("Fips");
    wl_data_poll();
    assert(wl_parse_header(src.tx_buf,src.tx_len,h)==1 && h.opcode==2 && h.obj_id==7);
    assert(pipe(p)==0);
    receive_pipe(dst,p[1]); wl_data_poll();
    assert(read(p[0],text,8)==4 && !strcmp(text,"Fips")); close(p[0]);
    assert(pipe(p)==0); close(p[0]);
    receive_pipe(dst,p[1]); wl_data_poll();
    assert(fcntl(p[1],F_GETFD)==-1);
    assert(pipe(p)==0);
    receive_pipe(dst,p[1]); wl_data_disconnect(dst);
    assert(fcntl(p[1],F_GETFD)==-1); close(p[0]);
    wl_data_disconnect(src);
    close(sv[0]); close(sv[1]);
}
int main() {
    signal(SIGPIPE,SIG_IGN);
    clipboard_test();
    int w,h;
    wl_compute_max_client_dims(1280,800,w,h);
    assert(w+18<=1280 && h+35+8+6<=800-64);
    void* ctx=xkb_context_new(0);
    void* map=xkb_keymap_new_from_string(ctx,kFipsosXkbKeymap,1,0);
    assert(map);
    void* state=xkb_state_new(map);
    for (unsigned char ch : "Az09@/-?:![]{}#$%&*()<>\xf1\xd1\xe1\xc9\xfa") {
        if (!ch) continue;
        auto key=map_key_to_evdev(ch);
        xkb_state_update_mask(state,key.mods_depressed,0,0,0,0,0);
        assert(xkb_state_key_get_utf32(state,key.evdev_code+8)==ch);
    }
    xkb_state_unref(state); xkb_keymap_unref(map); xkb_context_unref(ctx);
    fipsos::ui::spanish_layout=true;
    assert(fipsos::ui::desktop_key(';')==0xf1);
    assert(!fipsos::ui::desktop_key('\'') && fipsos::ui::desktop_key('a')==0xe1);
    test_pcm();
}
