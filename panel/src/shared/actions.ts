import { ApiError } from '../api/client'
import type { Group, Member, ModeName, Persistence, RuleSet } from '../api/types'
import type { ProbeTarget } from '../lib/policy'
import { NotRunning, staleAfterSelect, type CloseResult } from '../session/commands'
import type { Session } from '../session/session'
import { toast } from '../ui/toast'

// 界面上的操作：下命令，把结果说清楚。

export const MODES: { value: ModeName; label: string }[] = [
  { value: 'rule', label: '规则' },
  { value: 'global', label: '全局' },
  { value: 'direct', label: '直连' },
]

/** `run`：界面上给出这个操作时的运行。换了就不执行。 */
export async function setMode(session: Session, run: string, mode: ModeName): Promise<void> {
  const { label } = MODES.find((m) => m.value === mode)!
  try {
    const persistence = await session.commands.setMode(run, mode)
    if (saved(persistence, `已切换到${label}模式`)) {
      toast(`已切换到${label}模式，已有的连接不受影响`)
    }
  } catch (error) {
    failed(error, '切换模式')
  }
}

export async function selectMember(
  session: Session,
  run: string,
  group: Group,
  member: Member,
): Promise<void> {
  // 发请求之前定下来：之后新来的已经走新的了，不能一起断开。表还没读全时不给这个操作
  const { active, loaded } = session.connections.value
  const stale = loaded ? staleAfterSelect(active, group.tag, member.tag) : []
  const turn = session.commands.selection(group.id) + 1
  try {
    const persistence = await session.commands.select(run, group.id, member.id)
    if (!saved(persistence, `${group.tag} 已切换到 ${member.tag}`)) return
    if (stale.length === 0) {
      toast(`${group.tag} 已切换到 ${member.tag}`)
      return
    }
    toast(`${group.tag} 已切换到 ${member.tag}，${stale.length} 条已有的连接还走原来的`, {
      action: {
        label: '断开这些连接',
        run: () => {
          if (session.commands.selection(group.id) !== turn) {
            toast(`${group.tag} 又切换过了，没有断开`, { tone: 'warn' })
            return
          }
          // 别的面板也可能切过：现在走得对的不断
          const { groups } = session.policy.value
          const now = groups.find((g) => g.id === group.id)
          const selected = now?.members.find((m) => m.id === now.selected)
          if (!selected) return
          const wrong = new Set(
            staleAfterSelect(session.connections.value.active, group.tag, selected.tag),
          )
          const ids = stale.filter((id) => wrong.has(id))
          if (ids.length === 0) toast('这些连接已经结束了')
          else void closeConnections(session, run, ids)
        },
      },
    })
  } catch (error) {
    failed(error, '切换')
  }
}

export async function probe(
  session: Session,
  run: string,
  { group, member }: ProbeTarget,
): Promise<void> {
  try {
    await session.commands.probe(run, group.id, member?.id ?? null)
  } catch (error) {
    failed(error, '测试延迟')
  }
}

/** 更新这些规则集：一份，或者全部。 */
export async function updateRuleSets(
  session: Session,
  run: string,
  sets: RuleSet[],
): Promise<void> {
  const all = sets.length === session.ruleSets.value?.length
  try {
    await session.commands.updateRuleSets(
      run,
      sets.map((s) => s.id),
      all,
    )
  } catch (error) {
    failed(error, '更新规则集')
  }
}

export async function closeAll(session: Session, run: string): Promise<void> {
  try {
    toast(`正在断开 ${await session.commands.closeAll(run)} 条连接`)
  } catch (error) {
    failed(error, '断开连接')
  }
}

export async function closeConnections(session: Session, run: string, ids: string[]): Promise<void> {
  let result: CloseResult
  try {
    result = await session.commands.close(run, ids)
  } catch (error) {
    return failed(error, '断开连接')
  }
  if (session.signal.aborted) return
  const { accepted, gone, failed: errors } = result
  if (errors > 0) toast(`${errors} 条连接没能断开`, { tone: 'bad' })
  else if (accepted > 0) {
    // 单独一条的结果在那一行上看得到
    if (ids.length > 1) toast(`正在断开 ${accepted} 条连接`)
  } else if (gone > 0) toast(gone === 1 ? '这条连接已经结束了' : '这些连接已经结束了')
}

/** 没能保存时说清楚，返回 false。切换本身已经生效。 */
function saved({ status, error }: Persistence, done: string): boolean {
  if (status === 'failed') {
    toast(`${done}，但没能保存，下次启动会恢复原来的${error ? `：${error}` : ''}`, { tone: 'warn' })
    return false
  }
  if (status === 'disabled') {
    toast(`${done}。这个内核不保存选择，下次启动会恢复原来的`, { tone: 'warn' })
    return false
  }
  return true
}

function failed(error: unknown, what: string): void {
  // 退出时取消的
  if (error instanceof DOMException && error.name === 'AbortError') return
  if (error instanceof NotRunning) {
    toast(`内核断开过或者重启过，没有${what}`, { tone: 'warn' })
    return
  }
  if (error instanceof ApiError) {
    // 401 会回到连接页，那里会说
    if (error.status === 401) return
    if (error.code === 'stale_run') {
      toast(`内核重启过，没有${what}，请再试一次`, { tone: 'warn' })
      return
    }
    toast(`${what}失败：${error.message}`, { tone: 'bad' })
    return
  }
  // 请求可能已经到了内核，只是没等到回复
  toast(`${what}没有收到结果，请看现在的状态`, { tone: 'warn' })
}
