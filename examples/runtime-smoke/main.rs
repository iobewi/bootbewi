#![no_std]
#![no_main]

use core::fmt::{self, Write as _};

use bootbewi::runtime::{self, Config, Console as _, Primary, Services, SpaceSpec};
use bootbewi_config_space::Budget;

const SPACES: &[SpaceSpec] = &[SpaceSpec::new("smoke", 8)];
const VALUE: &[u8] = b"ready";

#[esp_hal::main]
fn main() -> ! {
    Primary.write_bytes(b"runtime-smoke: entry\r\n");
    let result = runtime::run(
        Config {
            partition: "config",
            spaces: SPACES,
        },
        product,
    );
    if let Err(error) = result {
        use runtime::Error::*;
        let message = match error {
            Flash => "flash",
            Table(_) => "table",
            ConfigPartition => "partition",
            ConfigAdmission => "admission",
            ConfigMount => "mount",
            ConfigFormat => "format",
            Pending => "pending",
            Application(reason) => reason,
        };
        Primary.write_bytes(b"runtime-smoke: FAILED ");
        Primary.write_bytes(message.as_bytes());
        Primary.write_bytes(b"\r\n");
    }
    loop {
        core::hint::spin_loop();
    }
}

async fn product(mut services: Services<'_>) -> Result<(), &'static str> {
    if !services
        .partitions
        .entries()
        .any(|entry| entry.name == "config")
    {
        return Err("region");
    }
    services.console.write_bytes(b"runtime-smoke: claim\r\n");
    let space = services
        .config
        .claim("smoke", Budget::new(8))
        .map_err(|_| "claim")?;
    services.console.write_bytes(b"runtime-smoke: load\r\n");
    match space.load().await.map_err(|_| "load")? {
        None => {
            services.console.write_bytes(b"runtime-smoke: commit\r\n");
            space.commit(VALUE).await.map_err(|_| "commit")?;
            services
                .console
                .write_bytes(b"runtime-smoke: written; reset without flashing again\r\n");
        }
        Some(snapshot) if snapshot.data == VALUE => {
            services
                .console
                .write_bytes(b"runtime-smoke: persisted\r\n");
        }
        Some(_) => return Err("unexpected value"),
    }
    Ok(())
}

struct PanicConsole;

impl fmt::Write for PanicConsole {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        Primary.write_bytes(text.as_bytes());
        Ok(())
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    Primary.write_bytes(b"runtime-smoke: PANIC");
    if let Some(location) = info.location() {
        let _ = write!(
            PanicConsole,
            " at {}:{}:{}",
            location.file(),
            location.line(),
            location.column(),
        );
    }
    let _ = write!(PanicConsole, " | {}\r\n", info.message());
    loop {
        core::hint::spin_loop();
    }
}
