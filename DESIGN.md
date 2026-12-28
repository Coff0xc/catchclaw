# CatchClaw 界面设计 / CatchClaw UI design

CatchClaw 服务于 AI 资产证据核对、风险处置与运行时审阅。界面围绕三个日常问题展开：哪些项目需要处理、证据是否充分、处置是否得到独立验证。

The visual identity is a calm evidence desk. The original CatchClaw mark and petrol-teal accent identify the product, with restrained surfaces, clear status words and dense but legible information. The design adopts the attached Impeccable reference's component principles for the CatchClaw workflow and content.

## Visual system

- Light by default, with a selectable graphite dark theme. Brand teal is reserved for primary actions and selection. Risk, pending evidence and confirmed states use their own semantic foreground/background pairs and visible labels.
- A compact global header and 232px navigation give context without overwhelming the workspace. Mobile navigation and evidence tables reflow without horizontal page overflow.
- Inter and JetBrains Mono are bundled with their SIL Open Font Licenses. Chinese text uses the installed system CJK fonts. Monospace is used for identifiers, timestamps and technical evidence. Numeric comparisons use tabular figures.
- Components use 6px/8px/14px radius steps, a 16px spacing rhythm, thin separators, a subtle surface shadow and visible keyboard focus. Controls use 150ms transitions, explicitly opened views use a 180ms five-pixel reveal, and actual outcomes get a single 580ms semantic highlight. A delayed indeterminate brand line and per-control spinner show ongoing foreground operations; coverage, handoff and guided-shift progress use reported counts and highlight changes once. Reduced-motion preferences disable movement while preserving all state cues. Unchanged evidence rows and automatic redraws remain stable.
- Render actual authorized product records and explicit synthetic examples. Keep existing source, scope, approval, historical cutoff and evidence distinctions intact. All frontend resources are served locally.

Shared UI tokens and local font resources live in `go/internal/enterprise/deskui`. Classic and runtime desk pages consume the same variables and visual language while keeping their existing API contracts. Standalone reports use matching semantic colors and system font fallbacks.
