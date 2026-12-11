// The language model runs inside this worker, on this device. Weights are public files fetched once
// from Hugging Face and cached by the browser. No note, message or prompt ever leaves the device.
import { pipeline, env, TextStreamer } from '@huggingface/transformers';
env.allowLocalModels = false;
env.useBrowserCache = true;
env.backends.onnx.wasm.wasmPaths = new URL('./ort/', self.location.href).href;

const MODELS = {
  big: { id: 'onnx-community/Qwen2.5-1.5B-Instruct', dtype: 'q4f16', label: 'Qwen2.5 1.5B' },
  small: { id: 'onnx-community/Qwen2.5-0.5B-Instruct', label: 'Qwen2.5 0.5B' },
  // QUILL holders on a GPU with 16-bit float support get the newer, larger model.
  holder: { id: 'onnx-community/Qwen3-1.7B-ONNX', dtype: 'q4f16', label: 'Qwen3 1.7B', think: true },
};
const SYS = {
  summarize: 'Summarize the user\'s note in 2 to 4 short bullet points. Use only what the note says. Plain text, each bullet starts with "- ".',
  title: 'Write a short title (max 6 words) for the user\'s note. Reply with the title only, no quotes.',
  tidy: 'Rewrite the user\'s note so it is clear and well organised. Keep every fact, name and number exactly. Do not add anything new. Reply with the rewritten note only.',
  ask: 'Answer the question using only the notes provided. If the notes do not contain the answer, say "Your notes don\'t say." Answer in at most 3 sentences.',
  reply: 'Draft a short, friendly reply (1 to 3 sentences) to the last message in this private conversation. Reply with the draft only.',
  recap: 'Summarize this private conversation in 2 to 3 short sentences.',
  lens: 'Answer the question using only the numbered sources. End every sentence with the number of the source it comes from, like [1]. Copy names, dates and numbers exactly. If the sources do not contain the answer, say "Your sources don\'t say." At most 3 sentences.',
  chat: 'You are a helpful assistant. Do exactly what the user asks. Answer directly and briefly, in plain text.',
  letter: 'Help the user write a short letter to be opened in the future. Use the user\'s notes as the content. Keep their facts. Warm, simple English. At most 120 words. Reply with the letter only.',
};
// One worked example per task keeps small models on track.
const SHOT = {
  summarize: ['Note:\nCall the bank on Monday about the 450 EUR fee. Dad\'s birthday is on the 12th, book the restaurant. Finish the slides for Ana.', '- Call the bank on Monday about the 450 EUR fee\n- Book a restaurant for Dad\'s birthday on the 12th\n- Finish the slides for Ana'],
  title: ['Note:\nCall the bank on Monday about the 450 EUR fee. Book the restaurant for Dad\'s birthday.', 'Bank fee and birthday plans'],
  tidy: ['Note:\nbank monday 450 eur fee?? also dads bday 12th - restaurant', 'Call the bank on Monday about the 450 EUR fee.\nDad\'s birthday is on the 12th: book a restaurant.'],
};
let llm = null, spec = null;
async function gpu() { try { const a = self.navigator.gpu && await self.navigator.gpu.requestAdapter(); return a ? { ok: true, f16: a.features.has('shader-f16') } : { ok: false }; } catch { return { ok: false }; } }

self.onmessage = async ({ data: m }) => {
  const reply = (x) => self.postMessage({ id: m.id, ...x });
  try {
    if (m.type === 'load') {
      const g = await gpu();
      const device = g.ok ? 'webgpu' : 'wasm';
      // The 1.5B model needs 16-bit float GPU support; anything else gets the light model.
      spec = g.ok && g.f16 ? (m.holder ? MODELS.holder : MODELS.big) : MODELS.small;
      const dtype = spec.dtype || (device === 'webgpu' ? 'q4' : 'int8');
      llm = await pipeline('text-generation', spec.id, { device, dtype, progress_callback: (p) => { if (p.status === 'progress') self.postMessage({ type: 'progress', file: p.file, loaded: p.loaded, total: p.total }); } });
      return reply({ ok: true, model: spec.label, device, holder: !!m.holder });
    }
    if (m.type === 'run') {
      const streamer = new TextStreamer(llm.tokenizer, { skip_prompt: true, callback_function: (t) => self.postMessage({ type: 'token', id: m.id, t }) });
      const shot = SHOT[m.task] ? [{ role: 'user', content: SHOT[m.task][0] }, { role: 'assistant', content: SHOT[m.task][1] }] : [];
      const text = SHOT[m.task] ? 'Note:\n' + m.text.slice(0, 6000) : m.text.slice(0, 6000);
      const chatShot = m.task === 'chat' ? [{ role: 'user', content: 'Write a short message telling my friend I will be 10 minutes late.' }, { role: 'assistant', content: 'Hi! Sorry, I am running about 10 minutes late. I will be there soon.' }] : [];
      const turns = Array.isArray(m.history) ? m.history.slice(-8).map((x) => ({ role: x.role === 'assistant' ? 'assistant' : 'user', content: String(x.content).slice(0, 2000) })) : [];
      const msgs = [{ role: 'system', content: SYS[m.task] }, ...shot, ...chatShot, ...turns, { role: 'user', content: text }];
      const opts = { max_new_tokens: m.max || 220, do_sample: false, streamer };
      if (spec.think) { // Qwen3: build the prompt with thinking switched off, so it answers straight away
        const prompt = llm.tokenizer.apply_chat_template(msgs, { tokenize: false, add_generation_prompt: true, enable_thinking: false });
        const out = await llm(prompt, { ...opts, return_full_text: false, add_special_tokens: false });
        return reply({ ok: true, out: out[0].generated_text.replace(/<think>[\s\S]*?<\/think>/g, '').trim() });
      }
      const out = await llm(msgs, opts);
      return reply({ ok: true, out: out[0].generated_text.at(-1).content.trim() });
    }
  } catch (e) { reply({ ok: false, error: String(e && e.message || e) }); }
};
