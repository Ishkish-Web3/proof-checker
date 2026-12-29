/* AI assistant: all provider calls are made by the server-side /api/ai endpoint. */
(function (R) {
  async function ask(q, ctx, provider) {
    var r = await fetch('/api/ai', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ question: q, context: ctx || '', provider: provider || 'groq' })
    });
    var j;
    try { j = await r.json(); } catch (e) { throw new Error('The assistant isn’t available right now.'); }
    if (!r.ok) throw new Error((j && j.error) || 'The assistant isn’t available right now.');
    if (!j || typeof j.text !== 'string') throw new Error('The assistant returned an invalid response.');
    return { text: j.text, by: j.provider || 'selected provider', model: j.model || '' };
  }
  R.PCAI = { ask: ask };
})(self);
