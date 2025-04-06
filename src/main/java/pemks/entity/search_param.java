/**
 * Wuhan University Library for Cryptography (WULC) is an ongoing and portable 
 * cryptographic toolkit developed by Cryptography and Blockchain Technology
 * Laboratory · Wuhan University. 
 * This file is part of WULC. 
 * @copyright Copyright (c) 2018-2023 WULC authors
 * 
 * @file search_param.java
 * @brief to descirbe the entity of search_param
 * 
 * @author Qiao Hongyi (974446987@qq.com)
 * @version 0.1.1
 * @date 2023-01-16
 * 
 * @ingroup {group}
 */
package pemks.entity;

public class search_param {

    private Integer id;
    private String DO_name;

    public int getid(){
        return this.id;
    }
    public String getname(){
        return this.DO_name;
    }

    public void setId(Integer id) {
        this.id = id;
    }

    public void setName(String name) {
        this.DO_name = name;
    }
}
