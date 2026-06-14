import asyncio
from mitmproxy import options
from mitmproxy.tools.dump import DumpMaster

async def main():
    try:
        opts = options.Options(
            listen_host="127.0.0.1",
            listen_port=8080,
            ssl_insecure=True
        )
        master = DumpMaster(opts)
        print("Successfully created DumpMaster")
        
        # Stop after 2 seconds
        async def delayed_stop():
            await asyncio.sleep(2)
            master.shutdown()
        
        asyncio.create_task(delayed_stop())
        await master.run()
        print("Successfully ran DumpMaster")
    except Exception as e:
        print(f"Exception: {e}")

if __name__ == "__main__":
    asyncio.run(main())
