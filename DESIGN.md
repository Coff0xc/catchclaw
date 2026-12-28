# CatchClaw 界面设计 / CatchClaw UI design

CatchClaw 服务于 AI 资产证据核对、风险处置与运行时审阅。界面围绕三个日常问题展开：哪些项目需要处理、证据是否充分、处置是否得到独立验证。

CatchClaw is a focused AI security evidence studio. A crisper original claw mark, jade-teal actions, editorial information hierarchy and measured visualizations distinguish the product. The attached Impeccable reference informs the clear light canvas, singular brand accent, precise typography, progressive disclosure and motion timing.

## Visual system

- Light by default, with a selectable graphite dark theme. Jade-teal identifies primary actions, selected navigation and measured workflow values. Bounded neutral graphite instrument surfaces give the exercise preview and case distribution a focal point within the light workspace. Risk, pending evidence and confirmed states use semantic pairs and visible labels; the case ring and meters partition the real authorized workload.
- A 64px utility bar and 248px navigation establish the current page and workspace context. The desktop rail collapses into a focused workspace with keyboard recovery. Mobile navigation and evidence tables reflow without horizontal page overflow.
- Inter and JetBrains Mono are bundled with their SIL Open Font Licenses. Chinese text uses the installed system CJK fonts. Monospace is used for identifiers, timestamps and technical evidence. Numeric comparisons use tabular figures.
- Components use 6px/9px/16px radius steps, a 20px spacing rhythm and a single visual elevation treatment. Controls use 120ms transitions, initial and explicitly opened views use a 180ms reveal, and the navigation, case preview drawer and outcome toast use a 240ms transition. An actual outcome receives a single semantic highlight. Real foreground requests drive loading states, evidence and workflow progress use reported counts, and clickable case metrics filter the authorized list. Reduced-motion preferences disable movement while retaining all state cues.
- Render actual authorized product records and explicit synthetic examples. Keep existing source, scope, approval, historical cutoff and evidence distinctions intact. All frontend resources are served locally.

Shared UI tokens and local font resources live in `go/internal/enterprise/deskui`. Classic and runtime desk pages consume the same variables and visual language while keeping their existing API contracts. Standalone reports use matching semantic colors and system font fallbacks.
