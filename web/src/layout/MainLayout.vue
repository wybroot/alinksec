<template>
  <div class="layout">
    <!-- 侧边栏 -->
    <aside class="sidebar">
      <div class="logo">
        <div class="mark">AS</div>
        <div><b>ALinkSec</b><small>主机安全监测管理平台</small></div>
      </div>
      <nav class="nav">
        <div v-for="m in menus" :key="m.path" class="nav-item"
             :class="{ active: route.path === m.path }" :title="m.title" :aria-label="m.title"
             role="button" tabindex="0" @click="router.push(m.path)"
             @keydown.enter="router.push(m.path)" @keydown.space.prevent="router.push(m.path)">
          <el-icon><component :is="m.icon" /></el-icon><span>{{ m.title }}</span>
        </div>
      </nav>
      <div class="sidebar-foot">v1.0.0 · M5<br/>数据源：Agent 实采</div>
    </aside>

    <!-- 主区域 -->
    <div class="main">
      <header class="topbar">
        <div class="crumb">
          ALinkSec <el-icon><ArrowRight /></el-icon> <b>{{ route.meta.title }}</b>
        </div>
        <div class="topbar-right">
          <el-button size="small" type="primary" plain @click="router.push('/screen')">
            <el-icon style="margin-right:4px"><DataLine /></el-icon>安全大屏
          </el-button>
          <button
            type="button"
            style="background:transparent;border:0;padding:0;cursor:pointer;display:inline-flex;align-items:center"
            :title="openAlertCount != null ? `查看告警中心（待处置 ${openAlertCount} 条）` : '查看告警中心'"
            :aria-label="openAlertCount != null ? `查看告警中心（待处置 ${openAlertCount} 条）` : '查看告警中心'"
            @click="router.push('/alerts')"
          >
            <el-badge :value="openAlertCount ?? 0" :hidden="openAlertCount == null || openAlertCount <= 0" :max="99" :offset="[-2, 2]">
              <el-icon :size="18" color="#475569"><Bell /></el-icon>
            </el-badge>
          </button>
          <el-dropdown>
            <span style="display:flex;align-items:center;gap:8px;cursor:pointer">
              <el-avatar :size="30" style="background:#2563eb">{{ (user?.username || 'A')[0].toUpperCase() }}</el-avatar>
              <span style="font-size:13px">{{ user?.nickname || user?.username || '管理员' }}</span>
            </span>
            <template #dropdown>
              <el-dropdown-menu>
                <el-dropdown-item @click="passwordOpen=true">修改密码</el-dropdown-item>
                <el-dropdown-item divided @click="logout">退出登录</el-dropdown-item>
              </el-dropdown-menu>
            </template>
          </el-dropdown>
        </div>
      </header>

      <main class="content">
        <router-view />
      </main>
    </div>
  </div>
  <PasswordDialog v-model="passwordOpen" />
</template>

<script setup>
import { computed, onUnmounted, ref } from 'vue'
import PasswordDialog from '../components/PasswordDialog.vue'
const passwordOpen=ref(false)
import { useRoute, useRouter } from 'vue-router'
import { ElMessageBox, ElMessage } from 'element-plus'
import { getUser, logout as apiLogout } from '../api'
import { subscribeOpenAlertCount } from '../utils/alertBadge.js'

const route = useRoute()
const router = useRouter()
const user = computed(() => getUser())
const openAlertCount = ref(null)
const unsubscribeBadge = subscribeOpenAlertCount((count) => {
  openAlertCount.value = count
})
onUnmounted(unsubscribeBadge)

// 菜单由 router 子路由 meta 驱动，增删页面只改 router.js
const menus = router.getRoutes()
  .filter(r => r.path !== '/' && r.meta?.title && r.meta?.icon)
  .map(r => ({ path: r.path, title: r.meta.title, icon: r.meta.icon }))

const logout = async () => {
  try { await ElMessageBox.confirm('确定退出登录？', '提示', { type: 'warning' }) } catch { return }
  try{await apiLogout();router.push('/login')}catch(e){ElMessage.error(e.message || '登出未完成，请重试')}
}
</script>
