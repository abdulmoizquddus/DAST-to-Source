import openai
client = openai.OpenAI(
    api_key="sk-JGijJxXqPUtPMReTbj-L6A",
    base_url="https://litellm.wenni.io" # LiteLLM Proxy is OpenAI compatible, Read More: https://docs.litellm.ai/docs/proxy/user_keys
)

response = client.chat.completions.create(
    model="gpt-5", # model to send to the proxy
    messages = [
        {
            "role": "user",
            "content": "this is a test request, write a short poem"
        }
    ]
)

print(response)