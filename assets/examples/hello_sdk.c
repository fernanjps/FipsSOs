#include <stdio.h>
#include <fipsos/fips_str.h>
#include <fipsos/fips_json.h>
#include <fipsos/fips_sys.h>

int main(void) {
    char msg[64];
    fips_buf_t b;
    fips_buf_init(&b, msg, sizeof(msg));
    fips_buf_append_cstr(&b, "Hola desde fips-cc SDK!");

    char jbuf[128];
    fips_json_writer_t jw;
    fips_json_w_init(&jw, jbuf, sizeof(jbuf));
    fips_json_w_begin_obj(&jw);
    fips_json_w_key(&jw, "app");
    fips_json_w_str(&jw, "hello_sdk");
    fips_json_w_key(&jw, "msg");
    fips_json_w_str(&jw, msg);
    fips_json_w_key(&jw, "ms");
    fips_json_w_i64(&jw, (int64_t)fips_monotonic_ms());
    fips_json_w_end_obj(&jw);

    printf("%s\nJSON=%s\n", msg, jbuf);
    return 0;
}
