// Actual decoder/effect analysis over arithmetic encodings and ring depths.
// Link Zydis/Zycore; use function/data sections + --gc-sections to discard
// unneeded CodeGen members from the included implementation.
#include <cassert>
#include <cstdio>
#include "../../tools/recomp/codegen_x87.cpp"

int main() {
    ZydisDecoder decoder;
    ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32);
    unsigned cases = 0;
    for (unsigned prefix : {0xD8u, 0xDCu, 0xDAu, 0xDEu})
        for (unsigned operation : {0u, 1u, 4u, 5u, 6u, 7u})
            for (bool reg : {false, true}) {
                // DA register encodings are conditional moves/comparisons,
                // not integer arithmetic; those have only memory forms.
                if (reg && prefix == 0xDA) continue;
                for (unsigned i = 0; i < (reg ? 8u : 1u); ++i) {
                    const uint8_t bytes[] = {uint8_t(prefix), uint8_t((reg ? 0xC0u + i : 0u) | operation << 3)};
                    ZydisDecodedInstruction in;
                    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
                    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, bytes, 2, &in, ops))) continue;
                    const Effect e = X87Effect(in, ops);
                    // Check only the arithmetic family, not reserved opcodes
                    // or other instructions sharing these opcode groups.
                    const std::string name = ZydisMnemonicGetString(in.mnemonic);
                    if (name.find("add") == std::string::npos && name.find("mul") == std::string::npos &&
                        name.find("sub") == std::string::npos && name.find("div") == std::string::npos) continue;
                    assert(e.fpu && e.known);
                    int destination = 0;
                    if (reg) destination = in.operand_count_visible >= 2 ? int(ops[0].reg.value - ZYDIS_REGISTER_ST0) : 1;
                    assert(destination >= 0 && destination < 8);
                    for (int depth = -16; depth <= 16; ++depth) {
                        const int slot = ((destination - depth) % 8 + 8) % 8;
                        const uint16_t expected = uint16_t(1u << slot);
                        if (Written(e, depth, depth + e.delta) != expected) {
                            std::fprintf(stderr, "wrong write mask %s %02X %02X, depth %d, dst %d\n",
                                         name.c_str(), bytes[0], bytes[1], depth, destination);
                            return 1;
                        }
                        ++cases;
                    }
                }
            }
    assert(cases > 4000);
    std::printf("x87 write masks: %u decoded memory/register/pop and ring-depth cases passed\n", cases);
}
