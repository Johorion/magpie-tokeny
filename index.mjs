// magpie-tokeny — 将本机 Tokeny 的「内置模型」网关反代成 magpie 供应商（OpenCode 供应商插件）
// 认证：读取本机 Tokeny 登录态（DPAPI 解密）→ 走 Tokeny 的 DPoP + PKCE 拿到推理令牌 → 转发 OpenAI 兼容请求。
import { GW_BASE, MODELS, ensureToken, proxyFetch, waitForBrowserLogin, getAccountJwt, fetchMe, fetchGatewayAccount } from './tokeny-core.mjs';

const PROVIDER = 'tokeny';

function buildModels(){
  const out = {};
  for(const m of MODELS){
    out[m.id] = {
      name: m.name,
      limit: { context: m.context, output: m.output },
      reasoning: !!m.reasoning,
      tool_call: !!m.tool,
      modalities: { input: m.image ? ['text','image'] : ['text'] },
    };
  }
  return out;
}

// 取当前账号昵称/手机号用于“名字显示”
async function accountMeta(){
  try{
    const u = await fetchMe(await getAccountJwt());
    return { accountId: (u.nickname || u.mobile || String(u.id || '')), email: u.mobile || undefined, nickname: u.nickname || undefined, userId: u.id };
  }catch{ return {}; }
}

const TokenyPlugin = async ({ client } = {}) => ({
  // 声明供应商与模型
  config: async (cfg) => {
    cfg.provider ??= {};
    cfg.provider[PROVIDER] ??= {
      name: 'Tokeny 内置模型',
      npm: '@ai-sdk/openai-compatible',
      api: GW_BASE,
      models: buildModels(),
    };
  },

  auth: {
    provider: PROVIDER,
    methods: [
      {
        type: 'oauth',
        label: '本机 Tokeny（自动读取，无需输入）',
        async authorize() {
          return {
            instructions: '正在自动读取本机 Tokeny 登录态（桌面端 / 浏览器均可），无需输入任何内容…',
            method: 'auto',
            async callback() {
              try {
                await ensureToken();
                const m = await accountMeta();
                return { type: 'success', key: 'local', accountId: m.accountId, metadata: { source: 'local', email: m.email, nickname: m.nickname, userId: m.userId } };
              } catch (e) {
                return { type: 'failed', error: '未检测到本机/浏览器 Tokeny 登录态：' + (e && e.message || e) };
              }
            },
          };
        },
      },
      {
        type: 'oauth',
        label: '浏览器登录 tokeny-ai.com',
        async authorize() {
          return {
            url: 'https://tokeny-ai.com/i/9QTBMSQ2',
            instructions: '在弹出的浏览器里登录 Tokeny（微信扫码或手机号）。登录完成后本插件会自动读取浏览器登录态，无需其他操作。',
            method: 'auto',
            async callback(_code, ctx) {
              const signal = ctx && ctx.signal;
              const r = await waitForBrowserLogin({ signal });
              if (r.ok) {
                let meta = { source: 'browser' }, accountId;
                try { const u = await fetchMe(r.token); meta = { source: 'browser', email: u.mobile, nickname: u.nickname, userId: u.id }; accountId = u.nickname || u.mobile || String(u.id || ''); } catch {}
                return { type: 'success', key: 'local', accountId, metadata: meta };
              }
              return { type: 'failed', error: r.error };
            },
          };
        },
      },
    ],
    // 每个请求都走我们的反代 fetch（内部自动带 DPoP 令牌与 nonce）
    async loader() {
      return {
        baseURL: GW_BASE,
        apiKey: 'local',
        async fetch(input, init) {
          return proxyFetch(input, init);
        },
      };
    },
    // 额度卡片：显示账号名 + 真实积分余额（model-gateway/account.pointsBalance）
    async usage() {
      try {
        const jwt = await getAccountJwt();
        const u = await fetchMe(jwt);
        let acc = null; try { acc = await fetchGatewayAccount(jwt); } catch {}
        const pts = acc ? Number(acc.pointsBalance || 0) : Number(u.point || 0);
        const per = acc ? Number(acc.pointsPerCny || 0) : 0;
        const windows = [
          { name: '积分余额', unit: '积分', balance: pts, display: pts + ' 积分' + (per ? ` (≈ ¥${(pts / per).toFixed(2)})` : '') },
        ];
        if (acc && Number(acc.subscriptionAvailablePoints || 0) > 0) {
          windows.push({ name: '订阅积分', unit: '积分', balance: Number(acc.subscriptionAvailablePoints), display: Number(acc.subscriptionAvailablePoints) + ' 积分' });
        }
        return {
          plan: 'Tokeny 内置模型',
          user: u.nickname ? (u.nickname + (u.mobile ? ' · ' + u.mobile : '')) : (u.mobile || undefined),
          windows,
        };
      } catch (e) {
        return { error: '读取额度失败：' + (e && e.message || e) };
      }
    },
  },

  // 每个账号的模型清单（这里与全局一致）
  provider: {
    id: PROVIDER,
    async models(provider) {
      return provider.models;
    },
  },
});

export default { id: PROVIDER, server: TokenyPlugin };
