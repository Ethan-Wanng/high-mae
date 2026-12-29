import {
  GlassAccordion,
  GlassAccordionContent,
  GlassAccordionItem,
  GlassAccordionTrigger,
} from '@/components/liquid-glass/glass-accordion'
import type { SystemConfig, WingStatus } from '@/lib/types'

export function HelpView({ status, config }: { status: WingStatus; config: SystemConfig }) {
  return (
    <div className="min-h-0 flex-1 overflow-y-auto pr-0.5">
      <div className="max-w-2xl">
        <GlassAccordion variant="tiles" defaultValue={['endpoints']}>
          <GlassAccordionItem value="endpoints">
            <GlassAccordionTrigger>本地入口</GlassAccordionTrigger>
            <GlassAccordionContent>
              <div className="grid grid-cols-2 gap-y-2 font-mono text-xs">
                <span className="text-[var(--ink-secondary)]">HTTP 代理</span>
                <span>127.0.0.1:{config.proxyPort || '10808'}</span>
                <span className="text-[var(--ink-secondary)]">SOCKS5</span>
                <span>127.0.0.1:10810</span>
                <span className="text-[var(--ink-secondary)]">本地 DNS</span>
                <span>127.0.0.2:53</span>
                <span className="text-[var(--ink-secondary)]">核心 API</span>
                <span>127.0.0.1:10809</span>
              </div>
            </GlassAccordionContent>
          </GlassAccordionItem>

          <GlassAccordionItem value="modes">
            <GlassAccordionTrigger>模式映射</GlassAccordionTrigger>
            <GlassAccordionContent>
              <div className="grid grid-cols-2 gap-y-2 text-xs">
                <span className="text-[var(--ink-secondary)]">直连</span>
                <span>中性灰</span>
                <span className="text-[var(--ink-secondary)]">系统代理</span>
                <span className="text-sky-400">蓝色</span>
                <span className="text-[var(--ink-secondary)]">TUN</span>
                <span className="text-amber-400">琥珀黄</span>
                <span className="text-[var(--ink-secondary)]">代理 + TUN</span>
                <span className="text-violet-400">紫色</span>
              </div>
            </GlassAccordionContent>
          </GlassAccordionItem>

          <GlassAccordionItem value="cmd">
            <GlassAccordionTrigger>命令行规则</GlassAccordionTrigger>
            <GlassAccordionContent>
              <div className="font-mono text-xs">go test -&gt; direct</div>
            </GlassAccordionContent>
          </GlassAccordionItem>

          <GlassAccordionItem value="runtime">
            <GlassAccordionTrigger>运行时</GlassAccordionTrigger>
            <GlassAccordionContent>
              <div className="grid grid-cols-2 gap-y-2 font-mono text-xs">
                <span className="text-[var(--ink-secondary)]">版本</span>
                <span>{status.version || '1.0.8'}</span>
                <span className="text-[var(--ink-secondary)]">内核</span>
                <span>Rust Tauri + Go Core</span>
                <span className="text-[var(--ink-secondary)]">管理员权限</span>
                <span>{status.isAdmin ? '已提权' : '标准用户'}</span>
                <span className="text-[var(--ink-secondary)]">热切换池</span>
                <span>{status.warmPoolSize ?? 0}</span>
              </div>
            </GlassAccordionContent>
          </GlassAccordionItem>
        </GlassAccordion>
      </div>
    </div>
  )
}
