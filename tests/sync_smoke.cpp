#include "sync_fixture.h"

#include <chrono>
#include <iostream>

// Opt in with --target wxdt_sync_smoke. Keep fixture creation and key import
// outside the measurement, and include process startup in both sync runs.
int main() {
  using namespace wxdt::test;
  using Clock = std::chrono::steady_clock;
  Fixture f;
  fs::remove(f.storage / f.shard1);
  fs::remove(f.storage / (f.shard1 + "-wal"));
  f.publish(f.shard0, f.schema +
      "CREATE TABLE Name2Id(user_name TEXT); INSERT INTO Name2Id VALUES ('mapped');"
      "WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<100000)"
      " INSERT INTO " + f.table +
      " SELECT n,n,1,1700000000+n,n,1,NULL,0,'Synthetic message '||n,NULL FROM ids;", 3);
  f.import_key();
  for (bool first : {true, false}) {
    const auto start = Clock::now();
    const auto report = f.cli({"sync", "--json"});
    const auto elapsed = std::chrono::duration<double>(Clock::now() - start);
    const auto json = checked(wxdt::parse_json(report));
    const auto& row = json.get("accounts")->as_array().at(0);
    const auto inserted = row.get("inserted")->as_int();
    WXDT_CHECK(inserted == (first ? 100000 : 0));
    std::cout << (first ? "first" : "repeat") << " sync seconds=" << elapsed.count()
              << " inserted=" << inserted << " window_checked="
              << row.get("window_checked")->as_int() << '\n';
  }
}
