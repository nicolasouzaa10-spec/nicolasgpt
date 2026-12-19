import express from "express";
import OpenAI from "openai";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const app = express();
const port = process.env.PORT || 3000;
const apiKey = process.env.OPENROUTER_API_KEY;

if (!apiKey) {
  console.warn("Aviso: OPENROUTER_API_KEY não foi configurada.");
}

const client = new OpenAI({
  apiKey: apiKey || "missing-key",
  baseURL: "https://openrouter.ai/api/v1",
  defaultHeaders: {
    "HTTP-Referer": process.env.APP_URL || "https://nicolasgpt.onrender.com",
    "X-Title": "NicolasGPT"
  }
});

app.use(express.json({ limit: "1mb" }));

app.get("/api/health", (_req, res) => {
  res.json({
    ok: true,
    provider: "openrouter",
    providerConfigured: Boolean(apiKey),
    model: process.env.OPENROUTER_MODEL || "openrouter/free"
  });
});

app.post("/api/chat", async (req, res) => {
  try {
    const message = typeof req.body?.message === "string"
      ? req.body.message.trim()
      : "";

    if (!message) {
      return res.status(400).json({ error: "A mensagem não pode ficar vazia." });
    }

    if (!apiKey) {
      return res.status(503).json({
        error: "OPENROUTER_API_KEY não foi configurada."
      });
    }

    const completion = await client.chat.completions.create({
      model: process.env.OPENROUTER_MODEL || "openrouter/free",
      temperature: 0.7,
      messages: [
        {
          role: "system",
          content: [
            "Você é o NicolasGPT.",
            "Converse naturalmente em português brasileiro.",
            "Entenda pedidos escritos livremente, sem exigir comandos prontos.",
            "Quando a pessoa pedir um script, explique o que será feito e entregue código organizado.",
            "Não diga que executou ou testou um código se isso não aconteceu.",
            "Pergunte detalhes somente quando forem realmente necessários.",
            "Preserve o contexto do jogo e das funções solicitadas."
          ].join(" ")
        },
        { role: "user", content: message }
      ]
    });

    const reply = completion.choices?.[0]?.message?.content ||
      "Não consegui gerar uma resposta.";

    res.json({ reply });
  } catch (error) {
    console.error("Erro ao chamar o OpenRouter:", error);
    const status = Number(error?.status) || 500;
    const message = error?.error?.message || error?.message || "erro desconhecido";
    res.status(status >= 400 && status < 600 ? status : 500).json({
      error: `OpenRouter: ${message}`
    });
  }
});

app.get("/", (_req, res) => {
  res.sendFile(path.join(__dirname, "..", "index.html"));
});

app.listen(port, "0.0.0.0", () => {
  console.log(`NicolasGPT com OpenRouter rodando na porta ${port}`);
});

