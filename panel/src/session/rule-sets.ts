import type { RuleSet } from '../api/types'
import { Store } from './store'

/** 远程规则集，按配置里的顺序。只认事件流，每一帧都是整份。null 是还没收到。 */
export class RuleSetsStore extends Store<RuleSet[] | null> {
  constructor() {
    super(null)
  }

  clear(): void {
    this.set(null)
  }

  apply({ rule_sets }: { rule_sets: RuleSet[] }): void {
    this.set(rule_sets)
  }
}
