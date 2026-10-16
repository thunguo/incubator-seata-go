
<!--  
    Licensed to the Apache Software Foundation (ASF) under one or more  
    contributor license agreements.  See the NOTICE file distributed with  
    this work for additional information regarding copyright ownership.  
    The ASF licenses this file to You under the Apache License, Version 2.0  
    (the "License"); you may not use this file except in compliance with  
    the License.  You may obtain a copy of the License at  

    http://www.apache.org/licenses/LICENSE-2.0  
      
    Unless required by applicable law or agreed to in writing, software  
    distributed under the License is distributed on an "AS IS" BASIS,  
    WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.  
    See the License for the specific language governing permissions and  
    limitations under the License.  
-->
<div style="align: center">

<img src="https://img.alicdn.com/imgextra/i1/O1CN011z0JfQ2723QgDiWuH_!!6000000007738-2-tps-1497-401.png" height="100" width="426"/>

</div>
# Seata-go: Simple Extensible Autonomous Transaction Architecture (Go version)

[![CI](https://github.com/apache/incubator-seata-go/actions/workflows/build.yml/badge.svg)](https://github.com/apache/incubator-seata-go/actions/workflows/build.yml)  [![license](https://img.shields.io/github/license/apache/incubator-seata-go.svg)](https://www.apache.org/licenses/LICENSE-2.0.html) [![codecov](https://codecov.io/gh/apache/incubator-seata-go/branch/master/graph/badge.svg)](https://codecov.io/gh/apache/incubator-seata-go) [Primary README](./README.md)


## What is Seata-go?


Apache Seata (incubating) is a mature distributed transaction framework and the de facto standard distributed transaction platform in the Java ecosystem. Seata-go is its Go implementation in the multilingual ecosystem, enabling interoperability between Java and Go so that Go developers can use Seata-go for distributed transactions. Visit the [Seata website](https://seata.apache.org/) for the quick start and documentation.

Seata-go follows the same principles as Seata-java and consists of TM, RM, and TC. It reuses the Java TC implementation, while its TM and RM integrate with Seata-java.

### Distributed transaction problems in microservices

Consider a traditional monolithic application with three business modules sharing one local datasource. Local transactions naturally guarantee data consistency.
![Monolithic App](https://img.alicdn.com/imgextra/i3/O1CN01FTtjyG1H4vvVh1sNY_!!6000000000705-0-tps-1106-678.jpg)
In a microservices architecture, these three modules become separate services with separate datasources ([database-per-service pattern](http://microservices.io/patterns/data/database-per-service.html)). Local transactions can guarantee data consistency within each service.

But **how can consistency be guaranteed across the entire business operation?**
![Microservices Problem](https://img.alicdn.com/imgextra/i1/O1CN01DXkc3o1te9mnJcHOr_!!6000000005926-0-tps-1268-804.jpg)


### How does Seata-go address this?

Seata-go was created to solve this problem.
![Seata solution](https://img.alicdn.com/imgextra/i1/O1CN01FheliH1k5VHIRob3p_!!6000000004632-0-tps-1534-908.jpg)
First, how do we define a **distributed transaction**?
We define a distributed transaction as a **global transaction** composed of a group of **branch transactions**, which are usually **local transactions**.
![Global & Branch](https://cdn.nlark.com/lark/0/2018/png/18862/1545015454979-a18e16f6-ed41-44f1-9c7a-bd82c4d5ff99.png)


Seata-go has three roles:

- **Transaction Coordinator (TC)**: Maintains global and branch transaction states and drives global commit or rollback.

- **Transaction Manager (TM)**: Defines the scope of a global transaction and starts, commits, or rolls it back.

- **Resource Manager (RM)**: Manages resources used by branch transactions, communicates with TC to register branches and report their states, and drives branch commit or rollback.
  ![Model](https://cdn.nlark.com/lark/0/2018/png/18862/1545013915286-4a90f0df-5fda-41e1-91e0-2aa3d331c035.png)


A typical Seata-go distributed transaction lifecycle is:



1. TM asks TC to start a new global transaction, and TC generates its XID.

2. The XID propagates through the microservice call chain.

3. RM registers each local transaction as a branch of the global transaction identified by the XID.

4. TM asks TC to commit or roll back the global transaction identified by the XID.

5. TC drives all branches associated with the XID to commit or roll back.

![Typical Process](https://cdn.nlark.com/lark/0/2018/png/18862/1545296917881-26fabeb9-71fa-4f3e-8a7a-fc317d3389f4.png)

For more principles and design details, see the [Seata Wiki](https://github.com/apache/incubator-seata/wiki).



### Background

##### Alibaba

- **TXC**: Taobao Transaction Constructor. Alibaba's middleware team started it in 2014 to address distributed transaction problems arising from the transition from monolithic applications to microservices.

- **GTS**: Global Transaction Service. TXC launched on Alibaba Cloud in 2016 under the name GTS.

- **Fescar**: The Fescar open source project began in 2019, based on TXC/GTS, to collaborate with the community.

##### Ant Financial

- **XTS**: Extended Transaction Service. Development of this distributed transaction middleware began in 2007. It is widely used at Ant Financial to ensure data consistency across databases and services.

- **DTX**: Distributed Transaction Extended. It was released on Ant Financial Cloud in 2013 under the name DTX.
##### Seata community

- **Seata**: Simple Extensible Autonomous Transaction Architecture. Ant Financial joined Fescar, making it a more neutral and open community, and Fescar was renamed Seata.

## How to run
```go

go get seata.apache.org/seata-go/v2@latest

```
> Note: `v2.0.0` cannot be installed as a Go module because its `go.mod` does not declare the `/v2` major-version suffix. Use `v2.1.0` or later.

For usage and integration examples, see [apache/seata-go-samples](https://github.com/apache/incubator-seata-go-samples).
## How to find the latest version
Visit Seata-Go's GitHub Releases page.

Open: https://github.com/apache/incubator-seata-go/releases

The latest tag / release is the current latest stable version.
## Documentation

[Quick start](./docs/quickstart_zh.md)

Visit the official website for the complete documentation: [Seata website](https://seata.apache.org/zh-cn/docs/overview/what-is-seata).
## Reporting issues

Use the [issue chooser](https://github.com/apache/incubator-seata-go/issues/new/choose) to report an issue.

## Security

Do not use the public issue tracker for security reports; see our [security policy](https://github.com/apache/incubator-seata/blob/2.x/SECURITY.md).

## Contributing
Seata-go is under active development, and we welcome contributors from across the industry. To contribute code, see the [contribution guidelines](./CONTRIBUTING_CN.md). You can also join our community DingTalk group, 33069364, to discuss the project.

## Contact

* Mailing list:  

  * dev@seata.apache.org - for development/user discussions   [subscribe](mailto:dev-subscribe@seata.apache.org), [unsubscribe](mailto:dev-unsubscribe@seata.apache.org), [archive](https://lists.apache.org/list.html?dev@seata.apache.org)

* Online chat:  

|                                                             DingTalk                                                              |                                                            WeChat official account                                                             |                                                          QQ                                                           |                                                        WeChat assistant                                                         |
|:---------------------------------------------------------------------------------------------------------------------------:|:----------------------------------------------------------------------------------------------------------------------------:|:---------------------------------------------------------------------------------------------------------------------:|:-------------------------------------------------------------------------------------------------------------------:|
| <img src="https://seata.apache.org/zh-cn/assets/images/dingtalk-group-67f42c9466fb2268b6927bb16b549d6c.jpg"  width="150" /> | <img src="https://seata.apache.org/zh-cn/assets/images/wechat-official-467d10305f5449e6b2096e65d23a9d02.jpg"  width="150" /> | <img src="https://seata.apache.org/zh-cn/assets/images/qq-group-8d8a89699cdb9ba8818364069475ba96.jpg"  width="150" /> | <img src="https://seata.apache.org/zh-cn/assets/images/wechat-f8a87a96973942b826e32d1aed9bc8d9.jpg"  width="150" /> |


## Seata ecosystem

* [Seata website](https://github.com/apache/incubator-seata.github.io) - Seata official website

* [Seata](https://github.com/apache/incubator-seata) - Seata client and server

* [Seata GoLang](https://github.com/apache/incubator-seata-go) - Seata Go client and server

* [Seata samples](https://github.com/apache/incubator-seata-samples) - Seata samples

* [Seata Go samples](https://github.com/apache/incubator-seata-go-samples) - Seata GoLang samples

* [Seata K8s integration](https://github.com/apache/incubator-seata-k8s) - Seata integration with K8s

* [Seata command-line tools](https://github.com/apache/incubator-seata-ctl) - Seata CLI tools

## Contributors

Seata-go thanks all contributors for their work. [[Contributors](https://github.com/apache/incubator-seata-go/graphs/contributors)]
## License

Seata-go is licensed under Apache 2.0. See the [LICENSE file](https://github.com/apache/incubator-seata-go/blob/master/LICENSE) for details.
