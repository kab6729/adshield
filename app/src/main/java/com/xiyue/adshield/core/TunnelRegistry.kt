package com.xiyue.adshield.core

/**
 * 隧道代际管理：每次启动分配一个新代号。
 * 旧隧道退出时的回调如果代号已过期，就不许再改全局状态——
 * 否则「旧隧道 finally 晚到」会把新隧道的 RUNNING 覆盖成 ERROR。
 */
class TunnelRegistry {

    @Volatile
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

    fun isCurrent(value: Int): Boolean = value == generation
}
