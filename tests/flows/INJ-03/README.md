# INJ-03: external data in the path of a file

Flows created in NiFi 2.8.0 and exported as flow definitions, with the JSON indented afterwards.
They are not meant to be run: the directories do not exist. The expected result of each case is
declared in [`expected.yml`](expected.yml), which leaves out the ENC-02 findings of the Processors
that receive the data: they have no *SSL Context Service*.

| Case | How the data reaches the path | Expected result |
|---|---|---|
| `received-filename` | `ListenHTTP` takes the attribute `filename` from an HTTP header, and `PutFile` uses it as the name of the file | Finding in `PutFile` |
| `filename-from-parameter` | A parameter of the URL, copied to the attribute `filename` | Finding in `PutFile` |
| `directory` | A parameter of the URL, in the directory where the file is written | Finding in *Directory* |
| `fetch-file` | A parameter of the URL, in the path of the file that is read | Finding in *File to Fetch* |
| `delete-directory` | A parameter of the URL, in the directory of the file that is deleted | Finding in *Directory Path* |
| `filename-regular-expression` | As `received-filename`, after `RouteOnAttribute` checks the name with `matches` | Finding. **Known false positive** |
| `missed-zip-path` | The path of a file inside the ZIP received, in the attribute `path` that `UnpackContent` writes | No findings. **Known false negative** |
| `control-generated-filename` | It does not: `filename` is overwritten with a name that is generated in the flow | No findings |
| `control-default-filename` | It does not: `HandleHttpRequest` does not take `filename` from the request | No findings |
| `control-number` | Converted with `toNumber()` | No findings |
| `control-allowed-values` | In the directory, after `RouteOnAttribute` checks that it is one of two values | No findings |
| `control-delete-filename` | In *Filename* of `DeleteFile`, which rejects files outside the directory | No findings |
