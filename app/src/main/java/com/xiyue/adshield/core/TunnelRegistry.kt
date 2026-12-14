package com.xiyue.adshield.core

/**
 * 隧道代际管理。
 *
 * 只做 isCurrent() 检查是不够的：检查通过到写状态之间，新隧道可能已经启动，
 * 旧回调照样能把 RUNNING 覆盖成 ERROR。所以状态更新必须和校验在同一个临界区里做。
 */
class TunnelRegistry {

    private var generation: Int = 0

    @Synchronized
    fun next(): Int {
        generation += 1
        return generation
    }

    /** 用户主动停止 / 服务销毁：让所有在途回调立刻失效。 */
    @Synchronized
    fun invalidate() {
        generation += 1
    }

    fun isCurrent(value: Int): Boolean = generation == value

    /**
     * 只有在代际仍然有效时才执行 block，且校验与执行在同一把锁内。
     * @return 是否真的执行了
     */
    @Synchronized
    fun runIfCurrent(value: Int, block: () -> Unit): Boolean {
        if (generation != value) return false
        block()
        return true
    }
}
