#pragma once

#include "duckdb.hpp"

namespace duckdb {

//! A consumer of secret_compute that knows only DuckDB's secret manager (specs/048): what mssql-extension does with
//! an mssql_backup_key whose unwrap is computed, reduced to SQL functions.
class ComputeConsumerExtension : public Extension {
public:
	void Load(ExtensionLoader &loader) override;
	std::string Name() override;
	std::string Version() const override;
};

} // namespace duckdb
