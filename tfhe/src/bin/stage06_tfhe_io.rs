use std::{error::Error, fs::File, io::BufReader};
use polars::prelude::*;
use tfhe::{prelude::*, ClientKey, FheInt32};

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("prepare") if args.len() == 4 => {
            let x: Vec<i64> = serde_json::from_reader(File::open(&args[2])?)?;
            if x.len() != 433 || x.iter().any(|v| !(-8192..=8192).contains(v)) {
                return Err("expected 433 bounded integers".into());
            }
            let cols: Vec<Series> = x.iter().enumerate()
                .map(|(i, v)| Series::new(&format!("f{:03}", i), &[*v])).collect();
            let mut df = DataFrame::new(cols)?;
            ParquetWriter::new(File::create(&args[3])?).finish(&mut df)?;
            println!("{{\"feature_count\":433}}");
        }
        Some("decrypt") if args.len() == 3 => {
            let key: ClientKey = bincode::deserialize_from(BufReader::new(File::open("client_key.bin")?))?;
            let results: Vec<FheInt32> = bincode::deserialize_from(BufReader::new(File::open("response.bin")?))?;
            if results.len() != 1 { return Err("expected exactly one response".into()); }
            let raw: i32 = results[0].decrypt(&key);
            let logit = raw as f64 / 1_000_000.0;
            println!("{}", serde_json::json!({"schema":1,"run_id":args[2],"raw":raw,
                "logit":logit,"sigmoid":1.0/(1.0+(-logit).exp())}));
        }
        _ => return Err("usage: stage06_tfhe_io prepare VECTOR_JSON PARQUET | decrypt RUN_ID".into()),
    }
    Ok(())
}
