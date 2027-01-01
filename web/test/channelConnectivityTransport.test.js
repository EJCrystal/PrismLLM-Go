import { after, afterEach, before, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { fileURLToPath } from 'node:url'
import { createServer } from 'vite'
import vue from '@vitejs/plugin-vue'
import { createSSRApp } from 'vue'
import { renderToString } from '@vue/server-renderer'

describe('渠道连通性检测传输方式', () => {
  let server, component, api, originalApi
  const originalWindow = globalThis.window
  const target = {
    channelId: 'channel', model: 'model-a', protocols: ['responses', 'chat_completions'],
    credentials: [{ id: 'key-a', name: '测试密钥' }],
  }
  const success = { success: true, statusCode: 200, latencyMs: 12 }

  before(async () => {
    server = await createServer({
      root: fileURLToPath(new URL('../', import.meta.url)),
      configFile: false, envFile: false, plugins: [vue()],
      optimizeDeps: { noDiscovery: true, include: [] },
      server: { middlewareMode: true, hmr: false }, appType: 'custom',
    })
    component = (await server.ssrLoadModule('/src/components/ChannelConnectivityPanel.vue')).default
    api = (await server.ssrLoadModule('/src/api.ts')).api
    originalApi = { ...api }
    globalThis.window = { setTimeout: () => 0 }
  })

  afterEach(() => { Object.assign(api, originalApi) })
  after(async () => { globalThis.window = originalWindow; await server?.close() })

  /** 渲染真实面板，并允许在初始加载后操作传输方式与执行检测。 */
  async function render(overrides, configure) {
    api.listModelTestTargets = async () => [target]
    api.getModelTestSettings = async () => ({ defaultPrompt: 'reply OK' })
    const channel = {
      id: 'channel', name: '测试渠道', enabled: true, protocols: ['responses', 'chat_completions'],
      requestPassthrough: true, responsesWebSocket: true, ...overrides,
    }
    return renderToString(createSSRApp({
      ...component, async setup(props, context) {
        const state = component.setup(props, context)
        await state.load()
        await configure?.(state)
        return state
      },
    }, { channel }))
  }

  it('默认保持 HTTP，发送所选模型、密钥和提示词', async () => {
    const requests = []
    api.testChannelModel = async (channelId, body) => { requests.push({ channelId, body }); return success }
    await render({}, async state => {
      await state.execute(state.createRow(target, 'key-a'))
    })
    assert.deepEqual(requests, [{
      channelId: 'channel',
      body: { model: 'model-a', keyId: 'key-a', protocol: 'responses', prompt: 'reply OK' },
    }])
  })

  it('单项检测分别发送 WebSocket 单轮与完整会话，并提示额外费用及首轮用量', async () => {
    const requests = []
    api.testChannelModel = async (_channelId, body) => { requests.push(body); return success }
    const html = await render({}, async state => {
      state.testWebSocket.value = true
      await state.execute(state.createRow(target, 'key-a'))
      state.fullSession.value = true
      await state.execute(state.createRow(target, 'key-a'))
    })
    assert.deepEqual(requests.map(body => body.transport), ['websocket', 'websocket_session'])
    assert.match(html, /检测 WebSocket 握手和单轮生成/)
    assert.match(html, /完整会话检测（共 4 轮，含空闲续接、工具往返和取消，会增加上游费用，展示首轮用量）/)
  })

  it('切换到不支持的渠道或协议后，即使保留勾选状态也不会发送 WebSocket', async () => {
    const requests = []
    api.testChannelModel = async (_channelId, body) => { requests.push(body); return success }
    for (const overrides of [{ requestPassthrough: false }, { responsesWebSocket: false }]) {
      const html = await render(overrides, async state => {
        state.testWebSocket.value = true
        state.fullSession.value = true
        await state.execute(state.createRow(target, 'key-a'))
      })
      assert.doesNotMatch(html, /检测 WebSocket 握手和单轮生成|完整会话检测/)
    }
    const html = await render({}, async state => {
      state.testWebSocket.value = true
      state.fullSession.value = true
      state.selectedProtocol.value = 'chat_completions'
      await state.execute(state.createRow(target, 'key-a'))
    })
    assert.doesNotMatch(html, /检测 WebSocket 握手和单轮生成|完整会话检测/)
    assert.deepEqual(requests.map(body => body.transport), [undefined, undefined, undefined])
    assert.equal(requests[2].protocol, 'chat_completions')
  })

  it('批量始终用 HTTP，避免每个模型隐式执行四轮会话', async () => {
    const requests = []
    api.testChannelModel = async (_channelId, body) => { requests.push(body); return success }
    const html = await render({}, async state => {
      state.targets.value = [target, { ...target, model: 'model-b' }]
      state.testWebSocket.value = true
      state.fullSession.value = true
      state.batch.value = true
      await state.runBatch()
      assert.equal(state.rows.value.length, 2)
      assert.equal(state.rows.value.every(row => row.result?.success), true)
    })
    assert.equal(requests.length, 2)
    assert.deepEqual(requests.map(body => body.model), ['model-a', 'model-b'])
    assert.equal(requests.every(body => body.transport === undefined), true)
    assert.doesNotMatch(html, /检测 WebSocket 握手和单轮生成|完整会话检测/)
  })
})
