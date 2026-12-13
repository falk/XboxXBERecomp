#include "../../tools/recomp/native_scan.h"
#include <cassert>
#include <cstdio>
#include <initializer_list>

static unsigned cases;
static void Check(const std::string& text, std::initializer_list<uint32_t> wanted) {
    assert(NativeSourceSymbols(text, false) == std::set<uint32_t>(wanted));
    ++cases;
}
int main() {
    assert(NativeSourceSymbols("// sub_00123456\n/* sub_00123457 */") == (std::set<uint32_t>{0x123456,0x123457}));
    assert(NativeSourceSymbols("void sub_0012\\\n3456();").empty());
    Check("// sub_00123456\n/* sub_00123457 */", {});
    Check("void sub_00123456(); // sub_00123457\n", {0x123456});
    Check("X86_FUNC(sub_00123456) {}", {0x123456});
    Check("__imp__sub_00123456(ctx, base);", {0x123456});
    Check("sub_00123456(ctx, base); sub_00123456(ctx, base);", {0x123456});
    Check("sub_0012345 sub_001234567 sub_00123456_x notsub_00123456 _sub_00123456", {});
    Check("sub_00aBcDeF", {0xABCDEF});
    Check("void sub_0012\\\n3456();", {0x123456});
    Check("void sub_0012\\\r\n3456();", {0x123456});
    Check("void sub_0012\\\r3456();", {0x123456});
    Check("// sub_00123456\\\nsub_00123457\nsub_00123458();", {0x123458});
    Check("/\\\n/ sub_00123456\nsub_00123457();", {0x123457});
    Check("/\\\n* sub_00123456 *\\\n/ sub_00123457();", {0x123457});
    Check("sub_0012/* hidden */3456", {});
    Check("// sub_00123456\rsub_00123457();", {0x123457});
    Check(R"fixture(asm("sub_00123456"); // sub_00123457)fixture", {0x123456});
    Check(R"fixture("// sub_00123456"; /* sub_00123457 */)fixture", {0x123456});
    Check(R"fixture("\"/* sub_00123456 */"; // sub_00123457)fixture", {0x123456});
    Check(R"fixture('"'; '/' ; '\''; sub_00123456(); // sub_00123457)fixture", {0x123456});
    Check(R"fixture(R"tag(// sub_00123456 /* sub_00123457 */ " )tag"; // sub_00123458)fixture", {0x123456,0x123457});
    Check(R"fixture(u8R"(// sub_00123456)"; sub_00123457(); /* sub_00123458 */)fixture", {0x123456,0x123457});
    Check(R"fixture(LR"__END__(/* sub_00123456 */)__END__"; // sub_00123457)fixture", {0x123456});
    Check(R"fixture(0x1'000; int q='//'; sub_00123456(); /* sub_00123457 */)fixture", {0x123456});
    Check(R"fixture(1.2'3e+4'5; 0x1'2p-3; '/*'; sub_00123456(); // sub_00123457)fixture", {0x123456});
    Check("/* unterminated sub_00123456", {});
    Check("\"unterminated // sub_00123456", {0x123456});
    Check("R\"tag(unterminated // sub_00123456", {0x123456});
    Check("R\"tag(before )tag\\\n\" // sub_00123456\n after )tag\"; sub_00123458(); // sub_00123457", {0x123456,0x123458});
    Check(R"fixture(R"0123456789abcdef(// sub_00123456)0123456789abcdef"; // sub_00123457)fixture", {0x123456});
    std::printf("native scan: %u comment/literal/splice/identifier cases passed\n", cases);
}
