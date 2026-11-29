/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <gssapi/gssapi.h>
#include <gssapi/gssapi_krb5.h>
#include <stdio.h>
#include <string.h>

static int print_name(gss_name_t name) {
    OM_uint32 minor = 0;
    gss_buffer_desc text = GSS_C_EMPTY_BUFFER;
    gss_OID type = GSS_C_NO_OID;
    if (gss_display_name(&minor, name, &text, &type) != GSS_S_COMPLETE) return 1;
    printf("%zu ", text.length);
    for (size_t i = 0; i < text.length; ++i) printf("%02x", ((unsigned char *)text.value)[i]);
    printf(" %u ", type ? type->length : 0);
    if (type) for (size_t i = 0; i < type->length; ++i) printf("%02x", ((unsigned char *)type->elements)[i]);
    puts("");
    return gss_release_buffer(&minor, &text) != GSS_S_COMPLETE;
}

int main(int argc, char **argv) {
    if (argc != 3) return 1;
    gss_OID types[] = { GSS_C_NT_HOSTBASED_SERVICE, GSS_C_NT_USER_NAME, GSS_KRB5_NT_PRINCIPAL_NAME };
    size_t which = strspn(argv[1], "x");
    if (which >= sizeof(types) / sizeof(types[0])) return 2;
    gss_buffer_desc input = { strlen(argv[2]), argv[2] };
    gss_name_t a = GSS_C_NO_NAME, b = GSS_C_NO_NAME;
    OM_uint32 minor = 0, major;
    major = gss_import_name(&minor, &input, types[which], &a);
    printf("import %u %u\n", major, minor);
    if (major != GSS_S_COMPLETE) return 0;
    if (print_name(a)) return 3;
    if (gss_duplicate_name(&minor, a, &b) != GSS_S_COMPLETE || print_name(b)) return 4;
    int equal = 0;
    if (gss_compare_name(&minor, a, b, &equal) != GSS_S_COMPLETE || !equal) return 5;
    if (gss_release_name(&minor, &a) != GSS_S_COMPLETE || gss_release_name(&minor, &b) != GSS_S_COMPLETE) return 6;
    gss_OID_set mechs = GSS_C_NO_OID_SET;
    if (gss_indicate_mechs(&minor, &mechs) != GSS_S_COMPLETE) return 7;
    int kerb = 0;
    if (gss_test_oid_set_member(&minor, gss_mech_krb5, mechs, &kerb) != GSS_S_COMPLETE || !kerb) return 8;
    printf("mechanisms %zu\n", mechs->count);
    return gss_release_oid_set(&minor, &mechs) != GSS_S_COMPLETE;
}
