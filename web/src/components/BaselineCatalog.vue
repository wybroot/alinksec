<template>
  <el-dialog v-model="visible" title="随版模板目录" width="min(960px, calc(100vw - 24px))" top="4vh" destroy-on-close>
    <div class="toolbar">
      <el-input v-model.trim="search" clearable placeholder="搜索发行版、模板或标准" style="max-width:300px" />
      <el-radio-group v-model="platform" size="small">
        <el-radio-button :value="0">全部</el-radio-button><el-radio-button :value="1">Linux</el-radio-button><el-radio-button :value="2">Windows</el-radio-button>
      </el-radio-group>
      <span>共 {{ filtered.length }} 个模板</span>
    </div>
    <p>展开查看检查项和未支持项。导入后需审核、在适用主机上测试通过，再手动发布。</p>
    <div class="catalog">
      <section v-for="entry in filtered" :key="entry.code">
        <div class="summary">
          <div>
            <strong>{{ entry.name }}</strong> <small>v{{ entry.version }}</small>
            <p>{{ entry.product }} · {{ entry.standard }}</p>
          </div>
          <el-button v-if="existing(entry)" size="small" @click="select(entry)">查看版本</el-button>
          <el-button v-else-if="admin" size="small" type="primary" plain :disabled="busy" @click="select(entry)">导入候选</el-button>
        </div>
        <details>
          <summary>{{ entry.items.length }} 项可核查 · {{ entry.unsupported.length }} 项未支持</summary>
          <p>系统版本匹配条件　{{ entry.osVersionPattern || '不限版本' }}</p>
          <ol><li v-for="item in entry.items" :key="item.code">{{ item.category }} · {{ item.name }}</li></ol>
          <p v-for="item in entry.unsupported" :key="item.ruleId">{{ item.ruleId }} · {{ item.reason }}</p>
        </details>
      </section>
      <el-empty v-if="!filtered.length" description="没有符合条件的随版模板，可调整关键词或导入自定义包" />
    </div>
  </el-dialog>
</template>

<script setup>
import { computed, ref } from 'vue'
const visible = defineModel()
const props = defineProps({ packages: Array, admin: Boolean, busy: Boolean, initialPlatform: Number })
const emit = defineEmits(['open', 'import'])
const search = ref(''), platform = ref(props.initialPlatform || 0)
const documents = import.meta.glob('../../../deploy/baseline/packages/**/*.json', { eager: true, query: '?raw', import: 'default' })
const priority = code => code.endsWith('-BASE') ? 0 : code.startsWith('ALINKSEC-MLPS2') ? 1 : 2
const entries = Object.values(documents).map(raw => ({ ...JSON.parse(raw), raw }))
  .sort((a, b) => priority(a.code) - priority(b.code))
const filtered = computed(() => entries.filter(e => (!platform.value || e.osType === platform.value)
  && [e.name, e.product, e.standard, e.code].join(' ').toLowerCase().includes(search.value.toLowerCase())))
const existing = e => props.packages.find(p => p.code === e.code && String(p.version) === String(e.version))
function select(entry) {
  visible.value = false
  const previous = existing(entry)
  if (previous) emit('open', previous.id)
  else if (props.admin) emit('import', new File([entry.raw], entry.code + '.json', { type: 'application/json' }))
}
</script>

<style scoped>
.catalog { max-height:58vh; overflow:auto; margin-top:14px; }
section { border-top:1px solid #e3ebed; padding:16px 10px; overflow-wrap:anywhere; }
.summary { display:flex; align-items:center; justify-content:space-between; gap:12px; }
strong { color:#1a383f; }
p,small { color:#60757d; line-height:1.65; font-size:13px; margin-top:4px; }
summary { color:#08796e; font-size:13px; cursor:pointer; margin-top:8px; }
ol { padding-left:24px; line-height:1.8; }
</style>
