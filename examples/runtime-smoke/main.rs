#![no_std]
#![no_main]

use bootbewi::runtime::{self, Config, Services, SpaceSpec};
use iobewi_config_space::Budget;
use iobewi_esp_console::{Console as _, Primary};

const SPACES: &[SpaceSpec] = &[SpaceSpec::new("smoke", 8)];
const VALUE: &[u8] = b"ready";

#[esp_hal::main]
fn main() -> ! {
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
    let space = services
        .config
        .claim("smoke", Budget::new(8))
        .map_err(|_| "claim")?;
    match space.load().await.map_err(|_| "load")? {
        None => {
            space.commit(VALUE).await.map_err(|_| "commit")?;
            Primary.write_bytes(b"runtime-smoke: written; reset without flashing again\r\n");
        }
        Some(snapshot) if snapshot.data == VALUE => {
            Primary.write_bytes(b"runtime-smoke: persisted\r\n");
        }
        Some(_) => return Err("unexpected value"),
    }
    Ok(())
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    Primary.write_bytes(b"runtime-smoke: PANIC\r\n");
    loop {
        core::hint::spin_loop();
    }
}
