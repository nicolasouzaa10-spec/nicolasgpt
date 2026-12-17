import express from "express";
import OpenAI from "openai";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const app = express();
const port = process.env.PORT || 3000;

if (!process.env.OPENAI_API_KEY) {
  console.warn("Aviso: OPENAI_API_KEY não foi configurada.");
}

const client = new OpenAI({
  apiKey: process.env.OPENAI_API_KEY
});

app.use(express.json({ limit: "1mb" }));

app.get("/api/health", (_req, res) => {
  res.json({ ok: true, providerConfigured: Boolean(process.env.OPENAI_API_KEY) });
});

app.post("/api/chat", async (req, res) => {
  try {
    const message = typeof req.body?.message === "string"
      ? req.body.message.trim()
      : "";

    if (!message) {
      return res.status(400).json({ error: "A mensagem não pode ficar vazia." });
    }

    if (!process.env.OPENAI_API_KEY) {
      return res.status(503).json({ error: "A chave da IA ainda não foi configurada no Render." });
    }

    const completion = await client.chat.completions.create({
      model: process.env.OPENAI_MODEL || "gpt-4o-mini",
      temperature: 0.7,
      messages: [
        {
          role: "system",
          content: [
            "Você é o NicolasGPT.",
            "Converse naturalmente em português brasileiro.",
            "Entenda pedidos escritos livremente, sem exigir comandos prontos.",
            "Quando a pessoa pedir um script, explique o que será feito e entregue um código organizado.",
            "Não invente que executou ou testou um código quando isso não aconteceu.",
            "Pergunte detalhes somente quando eles forem realmente necessários."
          ].join(" ")
        },
        { role: "user", content: message }
      ]
    });

    const reply = completion.choices?.[0]?.message?.content || "Não consegui gerar uma resposta.";
    res.json({ reply });
  } catch (error) {
    console.error("Erro ao chamar o modelo:", error);
    res.status(500).json({ error: "Não consegui conectar ao modelo de IA." });
  }
});

// Entrega o index.html na raiz, sem expor arquivos internos do projeto.
app.get("/", (_req, res) => {
  res.sendFile(path.join(__dirname, "..", "index.html"));
});

app.listen(port, "0.0.0.0", () => {
  console.log(`NicolasGPT rodando na porta ${port}`);
});
