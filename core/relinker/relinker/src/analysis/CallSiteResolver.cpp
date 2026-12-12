#include <relinker/analysis/CallSiteResolver.hpp>
#include <codegen/IInstructionScanner.hpp>
#include <codegen/x86/X64OpcodeConstants.hpp>
#include <cstring>
#include <limits>
#include <memory>
#include <optional>
#include <algorithm>
#include <utility>

namespace Relinker {

namespace {
using namespace Codegen::X64OpcodeConstants;

std::int32_t readDisp32(const std::vector<std::uint8_t>& text, std::size_t offset) {
    std::uint32_t v = 0;
    std::memcpy(&v, text.data() + offset, 4);
    return static_cast<std::int32_t>(v);
}

struct RelativeOperand {
    std::size_t DisplacementOffset;
    bool AddressSize32;
};

std::optional<RelativeOperand> relativeOperand(const std::vector<std::uint8_t>& text, const Codegen::InstructionMatch& m) {
    std::size_t cur = static_cast<std::size_t>(m.Offset);
    std::size_t end = cur + m.Length;
    bool hasRexW = false;
    bool addressSize32 = false;
    while (cur < end) {
        std::uint8_t b = text[cur];
        if (b >= RexMin && b <= RexMax) {
            hasRexW = (b & RexWBit) != 0;
            ++cur;
            continue;
        }
        if (b == PrefixRepne || b == PrefixSegCs || b == PrefixSegDs || b == PrefixSegEs || b == PrefixSegSs || b == PrefixAddressSize) {
            hasRexW = false;
            if (b == PrefixAddressSize) addressSize32 = true;
            ++cur;
            continue;
        }
        break;
    }
    if (cur + 2 > end) return std::nullopt;
    const std::uint8_t opcode = text[cur];
    if (opcode != OneByteGrp5Rm && (!hasRexW || opcode != OneByteModRmRangeJMax))
        return std::nullopt;
    const std::uint8_t modrm = text[cur + 1];
    const std::uint8_t mod = (modrm >> ModRmModShift) & ModRmModMask;
    const std::uint8_t rm = modrm & ModRmRmMask;
    if (mod != ModRmModIndirect || rm != ModRmRmRipRelative) return std::nullopt;
    const auto operation = (modrm >> ModRmRegShift) & ModRmRegMask;
    if (opcode == OneByteGrp5Rm && operation >= 2 && operation <= 6)
        return RelativeOperand{cur + 2, addressSize32};
    if (opcode == OneByteModRmRangeJMax && hasRexW)
        return RelativeOperand{cur + 2, addressSize32};
    return std::nullopt;
}

using CallSiteIndex = std::vector<std::pair<VirtualAddress, FileByteOffset>>;

void checkRanges(const std::vector<std::uint8_t>& textSection, const FileByteOffset textSectionVAddr, const VirtualAddress targetGotOrPltAddress, const ByteCount targetGotOrPltSize) {
    if (targetGotOrPltSize > std::numeric_limits<VirtualAddress>::max() - targetGotOrPltAddress)
        throw RelinkerException("Relocation target range exceeds the address space");
    if (textSection.size() > std::numeric_limits<FileByteOffset>::max() - textSectionVAddr)
        throw RelinkerException("Text section range exceeds the address space");
}

CallSiteIndex buildIndex(const std::vector<std::uint8_t>& textSection, const FileByteOffset textSectionVAddr, const std::vector<CodeRange>& unwindRanges) {
    CallSiteIndex index;
    auto scanner = Codegen::MakeInstructionScanner({}, unwindRanges);
    const auto candidateCount = std::count_if(textSection.begin(), textSection.end(), [](std::uint8_t b) {
        return b == OneByteGrp5Rm || b == OneByteModRmRangeJMax;
    });
    constexpr std::size_t MinRipRelativeInstructionBytes = 6;
    index.reserve(std::min(static_cast<std::size_t>(candidateCount), textSection.size() / MinRipRelativeInstructionBytes));
    scanner->VisitCodeSection(textSection, 0, textSection.size(), [&](const Codegen::InstructionMatch& m) {
        const auto operand = relativeOperand(textSection, m);
        if (!operand || operand->DisplacementOffset + 4 > textSection.size()) return;
        std::int32_t disp = readDisp32(textSection, operand->DisplacementOffset);
        VirtualAddress instrEnd = textSectionVAddr + m.Offset + static_cast<VirtualAddress>(m.Length);
        if (disp < 0 && instrEnd < static_cast<VirtualAddress>(-static_cast<std::int64_t>(disp))) return;
        if (disp > 0 && static_cast<VirtualAddress>(disp) > std::numeric_limits<VirtualAddress>::max() - instrEnd) return;
        VirtualAddress target = instrEnd + static_cast<VirtualAddress>(static_cast<std::int64_t>(disp));
        if (operand->AddressSize32) target = static_cast<std::uint32_t>(target);
        index.emplace_back(target, m.Offset);
    });
    std::sort(index.begin(), index.end());
    return index;
}

std::vector<FileByteOffset> sitesInRange(const CallSiteIndex& index, const FileByteOffset textSectionVAddr, const VirtualAddress targetGotOrPltAddress, const ByteCount targetGotOrPltSize) {
    const auto findTarget = [&](VirtualAddress target) {
        return std::lower_bound(index.begin(), index.end(), std::pair<VirtualAddress, FileByteOffset>{target, 0});
    };
    std::vector<FileByteOffset> sites;
    const auto upper = findTarget(targetGotOrPltAddress + targetGotOrPltSize);
    for (auto it = findTarget(targetGotOrPltAddress); it != upper; ++it)
        sites.push_back(textSectionVAddr + it->second);
    return sites;
}
}

class CallSiteResolver : public ICallSiteResolver {
public:
    std::vector<FileByteOffset> ResolveCallSites(const std::vector<std::uint8_t>& textSection, FileByteOffset textSectionVAddr, VirtualAddress targetGotOrPltAddress, ByteCount targetGotOrPltSize, const std::vector<CodeRange>& unwindRanges) override;
    std::vector<std::vector<FileByteOffset>> ResolveCallSitesForTargets(const std::vector<std::uint8_t>& textSection, FileByteOffset textSectionVAddr, const std::vector<VirtualAddress>& targetGotOrPltAddresses, ByteCount targetGotOrPltSize, const std::vector<CodeRange>& unwindRanges) override;
private:
    const std::vector<std::uint8_t>* _cachedTextPtr = nullptr;
    CallSiteIndex _cachedTargetToInstr;
    FileByteOffset _cachedTextVAddr = 0;
    std::vector<CodeRange> _cachedUnwindRanges;
};

std::vector<FileByteOffset> CallSiteResolver::ResolveCallSites(const std::vector<std::uint8_t>& textSection, const FileByteOffset textSectionVAddr, const VirtualAddress targetGotOrPltAddress, const ByteCount targetGotOrPltSize, const std::vector<CodeRange>& unwindRanges) {
    checkRanges(textSection, textSectionVAddr, targetGotOrPltAddress, targetGotOrPltSize);
    if (textSection.empty()) return {};
    if (_cachedTextPtr != &textSection || _cachedTextVAddr != textSectionVAddr || _cachedUnwindRanges != unwindRanges) {
        _cachedTargetToInstr = buildIndex(textSection, textSectionVAddr, unwindRanges);
        _cachedTextPtr = &textSection;
        _cachedTextVAddr = textSectionVAddr;
        _cachedUnwindRanges = unwindRanges;
    }
    return sitesInRange(_cachedTargetToInstr, textSectionVAddr, targetGotOrPltAddress, targetGotOrPltSize);
}

std::vector<std::vector<FileByteOffset>> CallSiteResolver::ResolveCallSitesForTargets(const std::vector<std::uint8_t>& textSection, const FileByteOffset textSectionVAddr, const std::vector<VirtualAddress>& targetGotOrPltAddresses, const ByteCount targetGotOrPltSize, const std::vector<CodeRange>& unwindRanges) {
    for (const auto target : targetGotOrPltAddresses)
        checkRanges(textSection, textSectionVAddr, target, targetGotOrPltSize);
    std::vector<std::vector<FileByteOffset>> sites(targetGotOrPltAddresses.size());
    if (textSection.empty() || targetGotOrPltAddresses.empty()) return sites;
    const auto index = buildIndex(textSection, textSectionVAddr, unwindRanges);
    for (std::size_t target = 0; target < targetGotOrPltAddresses.size(); ++target)
        sites[target] = sitesInRange(index, textSectionVAddr, targetGotOrPltAddresses[target], targetGotOrPltSize);
    return sites;
}

std::shared_ptr<ICallSiteResolver> MakeCallSiteResolver() { return std::make_shared<CallSiteResolver>(); }

}
