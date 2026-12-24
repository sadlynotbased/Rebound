use super::*;

#[test]
fn default_names_are_sanitized() {
    let hash = [0xab; 20];
    assert_eq!(safe_default_name("movie.mkv", &hash), "movie.mkv");
    assert_eq!(safe_default_name("a/b\\c", &hash), "a_b_c");
    assert_eq!(safe_default_name("..", &hash), util::hex_encode(&hash));
    assert_eq!(safe_default_name("  ", &hash), util::hex_encode(&hash));
}

#[cfg(unix)]
#[test]
fn a_colon_is_kept_in_the_default_name_on_unix() {
    // Only Windows treats `C:evil` as a drive prefix.
    assert_eq!(safe_default_name("C:evil", &[0xab; 20]), "C:evil");
}

#[cfg(windows)]
#[test]
fn a_drive_prefix_falls_back_to_the_info_hash_on_windows() {
    let hash = [0xab; 20];
    assert_eq!(safe_default_name("C:evil", &hash), util::hex_encode(&hash));
}

#[test]
fn speed_meter_uses_a_sliding_window() {
    let start = Instant::now();
    let mut meter = SpeedMeter::new(start, 0);
    assert_eq!(meter.speed(start), 0.0);
    meter.record(start + Duration::from_secs(1), 1_000_000);
    meter.record(start + Duration::from_secs(2), 3_000_000);
    let speed = meter.speed(start + Duration::from_secs(2));
    assert!((speed - 1_500_000.0).abs() < 1.0, "speed was {speed}");
    // Old samples leave the window as new ones arrive.
    meter.record(start + Duration::from_secs(10), 5_000_000);
    let speed = meter.speed(start + Duration::from_secs(10));
    assert!((speed - 250_000.0).abs() < 1.0, "speed was {speed}");
    // A meter with no recent samples reports zero.
    assert_eq!(meter.speed(start + Duration::from_secs(30)), 0.0);
}
